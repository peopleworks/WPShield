using System.Net;
using System.Reflection;
using System.Text.Json.Nodes;
using WPShield.Evidence;
using Xunit;

namespace WPShield.Evidence.Tests;

public sealed class EvidenceStoreTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-evidence-tests", Guid.NewGuid().ToString("N"));
    private long record;

    public EvidenceStoreTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string DbPath => Path.Combine(directory, EvidenceStore.FileName);

    private AuthFailure Failure(double minutesAgo, string? ip, string account = "admin", string reason = "bad-password",
        string channel = AttemptPairing.SecurityChannel, int type = 10, double seconds = 0, long? id = null) =>
        new(Now.AddMinutes(-minutesAgo).AddSeconds(seconds), channel, ip is null ? null : IPAddress.Parse(ip), null,
            account, reason, type, id ?? ++record);

    [Fact]
    public void EveryCatalogSettingDeclaresAnEditorWithAnAcceptedExampleAndSpanishHelp()
    {
        Assert.All(SettingCatalog.All.Values, definition =>
        {
            var editor = Assert.IsType<SettingEditor>(definition.Editor);
            Assert.NotEqual(SettingEditorKind.Json, editor.Kind);
            Assert.False(string.IsNullOrWhiteSpace(editor.ExampleJson), definition.Key);
            Assert.False(string.IsNullOrWhiteSpace(editor.DescriptionEs), definition.Key);
            Assert.NotEqual(definition.Description, editor.DescriptionEs);
            var example = JsonNode.Parse(editor.ExampleJson);
            Assert.NotNull(example);
            Assert.Null(definition.Validate(example));
            Assert.Null(definition.ValidateDetailed(example));
            Assert.Null(definition.Validate(definition.Default));
            if (editor.Kind == SettingEditorKind.Number)
            {
                var min = Assert.IsType<int>(editor.Minimum);
                var max = Assert.IsType<int>(editor.Maximum);
                Assert.InRange(example.GetValue<int>(), min, max);
                Assert.Equal(SettingProblemCode.OutOfRange, definition.ValidateDetailed(JsonValue.Create(max + 1))?.Code);
            }
            if (editor.Kind == SettingEditorKind.Choice)
            {
                var options = Assert.IsAssignableFrom<IReadOnlyList<SettingOption>>(editor.Options);
                Assert.NotEmpty(options);
                Assert.All(options, option =>
                {
                    Assert.Null(definition.Validate(JsonValue.Create(option.Value)));
                    Assert.False(string.IsNullOrWhiteSpace(option.Meaning));
                    Assert.False(string.IsNullOrWhiteSpace(option.MeaningEs));
                });
            }
        });
    }

    [Fact]
    public void TheWriterNeverCreatesTheDirectory()
    {
        var missing = Path.Combine(directory, "missing", EvidenceStore.FileName);
        Assert.Throws<DirectoryNotFoundException>(() => EvidenceStore.OpenForWriting(missing));
        Assert.False(Directory.Exists(Path.GetDirectoryName(missing)));
    }

    [Fact]
    public void AReaderCannotOpenWhatDoesNotExistNorWrite()
    {
        Assert.Throws<FileNotFoundException>(() => EvidenceStore.OpenReadOnly(DbPath));
        using (EvidenceStore.OpenForWriting(DbPath)) { }
        using var reader = EvidenceStore.OpenReadOnly(DbPath);
        Assert.True(reader.ReadOnly);
        Assert.Throws<InvalidOperationException>(() => new EvidenceWriter(reader));
        Assert.Throws<InvalidOperationException>(() => new EvidenceSettings(reader).Set("retention.raw_days", "7", "test", "test"));
    }

    [Fact]
    public void CatchingUpTwiceNeverCountsAnAttemptTwice()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        AuthFailure[] batch = [Failure(10, "203.0.113.1", id: 1), Failure(9, "203.0.113.1", id: 2)];

        Assert.Equal(2, writer.Append(batch));
        Assert.Equal(0, writer.Append(batch));

        var summary = new EvidenceQueries(store).Summary(Now.AddHours(-1), Now);
        Assert.Equal(2, summary.Attempts);
        var hourly = store.Scalar<long>("SELECT SUM(attempts) FROM hourly_sources;");
        Assert.Equal(2, hourly);
        Assert.Equal(2, writer.LastRecord(AttemptPairing.SecurityChannel)!.Value.RecordId);
    }

    [Fact]
    public void AnNlaPairIsStoredOnceWithTheAddress()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.Append([Failure(5, null, type: 3), Failure(5, "198.51.100.4", channel: AttemptPairing.RdpChannel, seconds: 1)]);

        var summary = new EvidenceQueries(store).Summary(Now.AddHours(-1), Now);
        Assert.Equal(1, summary.Attempts);
        Assert.Equal(0, summary.WithoutAddress);
        Assert.Equal(1, summary.Sources);
    }

    /// <summary>
    /// Only a 4625 and a Remote Desktop 140 are one attempt. A SQL Server login beside a 4625 from the same address
    /// in the same second is two attempts, and so are two of anything else.
    /// </summary>
    [Fact]
    public void ASqlServerLoginIsNeverPairedWithAWindowsLogon()
    {
        var security = Failure(5, "198.51.100.4", type: 3);
        var sql = Failure(5, "198.51.100.4", "sa", channel: AttemptPairing.SqlServerChannel, seconds: 0.5);
        var nla = Failure(5, null, type: 3, seconds: 0.2);
        var sqlLocal = Failure(5, null, "app", channel: AttemptPairing.SqlServerChannel, seconds: 0.4);
        var rdp = Failure(5, "198.51.100.4", channel: AttemptPairing.RdpChannel, seconds: 1);

        Assert.False(AttemptPairing.IsSameAttempt(security, sql));
        Assert.False(AttemptPairing.IsSameAttempt(sql, security));
        Assert.False(AttemptPairing.IsSameAttempt(nla, sqlLocal));
        Assert.False(AttemptPairing.IsSameAttempt(sql, rdp));
        Assert.True(AttemptPairing.IsSameAttempt(security, rdp));
        Assert.Equal(2, AttemptPairing.Pair([security, sql]).Count);
        Assert.Equal(2, AttemptPairing.Pair([nla, sqlLocal]).Count);

        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        Assert.Equal(2, writer.Append([security, sql]));
        var summary = new EvidenceQueries(store).Summary(Now.AddHours(-1), Now);
        Assert.Equal(2, summary.Attempts);
        Assert.Equal(1, summary.Sources);
        // Its own catch-up anchor: the collector reads the SQL Server channel from its last stored record.
        Assert.Equal(sql.RecordId, writer.LastRecord(AttemptPairing.SqlServerChannel)?.RecordId);
    }

    [Fact]
    public void ThePairingBufferHoldsRecordsUntilTheirPartnerCanArrive()
    {
        var buffer = new PairingBuffer();
        buffer.Add(Failure(0, null, type: 3));
        Assert.Empty(buffer.TakeReady(Now));
        buffer.Add(Failure(0, "198.51.100.4", channel: AttemptPairing.RdpChannel, seconds: 1));
        var ready = buffer.TakeReady(Now.AddSeconds(30));
        var only = Assert.Single(ready);
        Assert.Equal(AttemptPairing.RdpChannel, only.Channel);
        Assert.Empty(buffer.TakeReady(Now.AddSeconds(60), flushAll: true));
    }

    [Fact]
    public void QueriesAnswerWithSourcesNeighboursAndAccounts()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.Append([
            Failure(30, "203.0.113.1", "admin"), Failure(29, "203.0.113.1", "admin"), Failure(28, "203.0.113.1", "sa", "unknown-account"),
            Failure(27, "203.0.113.2"), Failure(26, "192.0.2.9", "backup"), Failure(25, null, type: 3)]);
        var queries = new EvidenceQueries(store);

        var summary = queries.Summary(Now.AddHours(-1), Now);
        Assert.Equal(6, summary.Attempts);
        Assert.Equal(3, summary.Sources);
        Assert.Equal(1, summary.WithoutAddress);
        Assert.Equal("admin", summary.TopAccount);
        Assert.True(summary.Detailed);

        var top = queries.TopSources(Now.AddHours(-1), Now, 10);
        Assert.Equal("203.0.113.1", top[0].Address);
        Assert.Equal(3, top[0].Attempts);
        Assert.Equal(2, top[0].Accounts);
        Assert.Equal(1, top[0].Neighbors);
        Assert.Equal(0, top.Single(s => s.Address == "192.0.2.9").Neighbors);

        var history = queries.SourceHistory("203.0.113.1", Now.AddHours(-1), Now);
        Assert.Equal(("admin", 2), history.Accounts[0]);
        Assert.Equal("sa", history.Recent[0].Account);
        Assert.Equal(1, history.DaysSeen);
        Assert.NotNull(history.FirstSeen);
    }

    [Fact]
    public void NetworksRankIpv4AndIpv6ByTheirShareOfAllAttemptsAndCountUtcDays()
    {
        using (var store = EvidenceStore.OpenForWriting(DbPath))
        {
            var writer = new EvidenceWriter(store);
            writer.Append([
                Failure(10, "203.0.113.7", "sample-user", "unknown-account"),
                Failure(20, "203.0.113.20"), Failure(24 * 60, "203.0.113.7"), Failure(24 * 60 + 2, "203.0.113.20"),
                Failure(25, "2001:db8:1::7"), Failure(26, "2001:db8:1::20"),
                Failure(30, "2001:db8:2::7"), Failure(31, "192.0.2.9")]);
        }
        using var reader = EvidenceStore.OpenReadOnly(DbPath);
        var queries = new EvidenceQueries(reader);
        var from = Now.AddDays(-2);
        var result = queries.TopNetworks(from, Now);

        Assert.True(result.Detailed);
        Assert.False(result.Truncated);
        Assert.Equal(queries.Summary(from, Now).Attempts, result.Attempts);
        Assert.Equal(8, result.Attempts);
        Assert.Equal(8, result.TopTenAttempts);
        Assert.Equal(3, result.NetworksFor80Percent);
        Assert.Equal(["203.0.113.0/24", "2001:db8:1::/64", "192.0.2.0/24", "2001:db8:2::/64"], result.Rows.Select(r => r.Network));
        Assert.Equal([0.5, 0.75, 0.875, 1.0], result.Rows.Select(r => r.CumulativeShare));
        Assert.Equal(1, result.Rows.Sum(r => r.Share));
        var leading = result.Rows[0];
        Assert.Equal(4, leading.Attempts);
        Assert.Equal(2, leading.Addresses);
        Assert.Equal(1, leading.UnknownAccount);
        Assert.Equal(2, leading.DaysSeen);
        Assert.Equal(Now.AddDays(-1).AddMinutes(-2), leading.First);
        Assert.Equal(Now.AddMinutes(-10), leading.Last);
        Assert.Equal(2, result.Rows[1].Addresses);
        Assert.Equal(1, result.Rows[1].DaysSeen);
        var limited = queries.TopNetworks(from, Now, 1);
        Assert.True(limited.Truncated);
        Assert.Equal(result.NetworksFor80Percent, limited.NetworksFor80Percent);
        Assert.Equal(result.TopTenAttempts, limited.TopTenAttempts);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void NetworkLimitsDoNotChangeTheRangeTotalAndCoverageIncludesGaps(bool prune)
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        var from = Now.AddDays(-30);
        writer.Append([Failure(20 * 24 * 60, "203.0.113.7", "sample-user", "unknown-account"),
            Failure(7, "203.0.113.20"), Failure(15, "2001:db8:1::7"), Failure(8, null)]);
        writer.BeginCoverage(EvidenceWriter.RawSource, from, from.AddDays(1));
        writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddHours(-1), Now);
        if (prune) writer.Prune(Now, new EvidenceLimits());
        var queries = new EvidenceQueries(store);

        var result = queries.TopNetworks(from, Now, 1);

        Assert.Equal(!prune, result.Detailed);
        Assert.True(result.Truncated);
        Assert.False(result.ScanTruncated);
        Assert.Equal(2, result.NetworkCount);
        Assert.Equal(4, result.Attempts);
        Assert.Equal(1, result.WithoutAddress);
        Assert.Equal(3, result.RankedAttempts);
        Assert.Null(result.NetworksFor80Percent);
        Assert.Equal(queries.Coverage(from, Now), result.Coverage);
        Assert.Contains(result.Coverage, c => c.To == from.AddDays(1));
        Assert.Contains(result.Coverage, c => c.From == Now.AddHours(-1));
        var row = Assert.Single(result.Rows);
        Assert.Equal(0.5, row.Share);
        Assert.Equal(2, row.DaysSeen);
        Assert.Equal(1, row.UnknownAccount);
        Assert.Equal(Now.AddDays(-20), row.First);
        Assert.Equal(Now.AddMinutes(-7), row.Last);
        var address = Assert.Single(queries.TopSources(from, Now, 1, "2001:db8:1::/64"));
        Assert.Equal("2001:db8:1::7", address.Address);
        Assert.Equal(0, address.Neighbors);
    }

    [Fact]
    public void NetworkScanReportsOmittedAddressesAndKeepsTheCompleteDenominator()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        const int bound = 200_000;
        var seen = EvidenceStore.ToMs(Now.AddMinutes(-10));
        store.Execute("""
            WITH RECURSIVE addresses(n) AS (VALUES(0) UNION ALL SELECT n + 1 FROM addresses WHERE n < $bound)
            INSERT INTO auth_failures(ts, channel, record_id, address, account, reason)
            SELECT $seen, $channel, n, printf('2001:db8:%x:%x::1', n / 65536, n % 65536), 'sample-user', 'bad-password'
            FROM addresses;
            """, null, ("$bound", bound), ("$seen", seen), ("$channel", AttemptPairing.SecurityChannel));
        var queries = new EvidenceQueries(store);

        var result = queries.TopNetworks(Now.AddHours(-1), Now, 1);

        Assert.True(result.ScanTruncated);
        Assert.True(result.Truncated);
        Assert.Equal(bound + 1, result.Attempts);
        Assert.Equal(bound, result.RankedAttempts);
        Assert.Equal(1.0 / (bound + 1), Assert.Single(result.Rows).Share);
        Assert.Null(result.NetworksFor80Percent);
    }

    [Fact]
    public void TimelineMarksWhatTheCollectorDidNotCover()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.Append([Failure(10, "203.0.113.1")]);
        writer.BeginCoverage(EvidenceWriter.RawSource, Now.AddMinutes(-30), Now);

        var buckets = new EvidenceQueries(store).Timeline(Now.AddHours(-1), Now, TimeSpan.FromMinutes(5));

        Assert.Equal(12, buckets.Count);
        Assert.All(buckets.Take(6), b => Assert.False(b.Covered));
        Assert.All(buckets.Skip(6), b => Assert.True(b.Covered));
        Assert.Equal(1, buckets.Sum(b => b.Attempts));
    }

    [Fact]
    public void AnotherSourcesCoverageDoesNotCoverFailedLogons()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.BeginCoverage("http-gateway", Now.AddHours(-1), Now);

        var buckets = new EvidenceQueries(store).Timeline(Now.AddHours(-1), Now, TimeSpan.FromMinutes(10));

        Assert.All(buckets, b => Assert.False(b.Covered));
    }

    [Fact]
    public void AFloodInOneInstantStaysBoundedAndStillPairsNeighbours()
    {
        var flood = Enumerable.Range(0, 20_000)
            .Select(i => Failure(1, $"203.0.113.{i % 250 + 1}", channel: AttemptPairing.SecurityChannel, type: 10, id: i + 1))
            .Append(Failure(1, null, type: 3, id: 30_000))
            .Append(Failure(1, "198.51.100.4", channel: AttemptPairing.RdpChannel, seconds: 0.5, id: 30_001));
        var timer = System.Diagnostics.Stopwatch.StartNew();

        var paired = AttemptPairing.Pair(flood);

        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(5), $"pairing took {timer.Elapsed}");
        Assert.Equal(20_001, paired.Count);
    }

    [Fact]
    public void AfterPruningOldPeriodsAnswerFromTheHourlyAggregatesAndSaySo()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.Append([Failure(60 * 24 * 20, "203.0.113.1", "admin"), Failure(60 * 24 * 20 - 1, "203.0.113.1", "sa", "unknown-account"),
            Failure(10, "203.0.113.1")]);

        var pruned = writer.Prune(Now, new EvidenceLimits());

        Assert.Equal(2, pruned.RawRowsDeleted);
        var queries = new EvidenceQueries(store);
        var month = queries.Summary(Now.AddDays(-30), Now);
        Assert.False(month.Detailed);
        Assert.Equal(3, month.Attempts);
        Assert.Equal(1, month.UnknownAccount);
        Assert.Null(month.TopAccount);
        Assert.True(queries.Summary(Now.AddDays(-1), Now).Detailed);
    }

    [Fact]
    public void PruningHonoursTheRowBoundAndKeepsAggregates()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.Append(Enumerable.Range(0, 50).Select(i => Failure(100 - i, "203.0.113.1")));

        writer.Prune(Now, new EvidenceLimits { MaxRawRows = 20 });

        Assert.Equal(20, store.Scalar<long>("SELECT COUNT(*) FROM auth_failures;"));
        Assert.Equal(50, store.Scalar<long>("SELECT SUM(attempts) FROM hourly_sources;"));
    }

    [Fact]
    public void DecisionsAreKeptAsAnAuditTrail()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        writer.RecordDecision(new(Now.AddMinutes(-5), "would-block", "203.0.113.1", "WP-SEC-001", "monitor",
            "12 failures in 10 minutes", "security-4625", Now.AddHours(1)));

        var decision = Assert.Single(new EvidenceQueries(store).Decisions(Now.AddHours(-1), Now));
        Assert.Equal("would-block", decision.Action);
        Assert.Equal("monitor", decision.Mode);
    }

    [Fact]
    public void DecisionCountsAreExactPerActionWhereAListStopsAtItsBound()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var writer = new EvidenceWriter(store);
        for (var i = 0; i < EvidenceQueries.MaxSources + 5; i++)
            writer.RecordDecision(new(Now.AddMinutes(-30).AddMilliseconds(i), "protected", "198.51.100.7", "HOST-AUTH-001", "monitor",
                "10 failed logons", "security-4625", Now.AddHours(1)));
        writer.RecordDecision(new(Now.AddMinutes(-10), "refused", "203.0.113.9", "HOST-AUTH-002", "monitor", "unreadable", null, null));
        writer.RecordDecision(new(Now.AddHours(-30), "report", "203.0.113.10", "HOST-AUTH-004", "monitor", "older", null, null));

        var queries = new EvidenceQueries(store);
        var counts = queries.DecisionCounts(Now.AddHours(-24), Now);

        Assert.Equal(EvidenceQueries.MaxSources + 5, counts["protected"]);
        Assert.Equal(1, counts["refused"]);
        Assert.False(counts.ContainsKey("report"));
        Assert.Equal(EvidenceQueries.MaxSources, queries.Decisions(Now.AddHours(-24), Now, int.MaxValue).Count);
    }

    [Fact]
    public void SettingsAreValidatedVersionedAndAudited()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var settings = new EvidenceSettings(store);
        Assert.Equal(14, settings.Get<int>("retention.raw_days"));

        var change = settings.Set("retention.raw_days", "30", "pedro", "keep a month of detail", Now);
        Assert.Null(change.OldValue);
        Assert.Equal("30", change.NewValue);
        Assert.Equal(30, settings.Get<int>("retention.raw_days"));
        Assert.Equal(TimeSpan.FromDays(30), settings.Limits().RawRetention);

        Assert.Throws<ArgumentException>(() => settings.Set("retention.raw_days", "0", "pedro", "too small"));
        Assert.Throws<ArgumentException>(() => settings.Set("retention.raw_days", "\"thirty\"", "pedro", "wrong type"));
        Assert.Throws<ArgumentException>(() => settings.Set("retention.raw_days", "{", "pedro", "not json"));
        Assert.Throws<KeyNotFoundException>(() => settings.Set("retention.rawdays", "7", "pedro", "typo"));
        Assert.Throws<ArgumentException>(() => settings.Set("retention.raw_days", "7", "pedro", ""));

        settings.Reset("retention.raw_days", "pedro", "back to default", Now.AddMinutes(1));
        Assert.Equal(14, settings.Get<int>("retention.raw_days"));
        var history = settings.History("retention.raw_days");
        Assert.Equal(2, history.Count);
        Assert.Null(history[0].NewValue);
        Assert.Equal("keep a month of detail", history[1].Reason);
        Assert.True(settings.List().Single(s => s.Key == "retention.raw_days").IsDefault);
    }

    [Fact]
    public void LabelsAcceptAddressesAndNetworksAndCleanTheText()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var settings = new EvidenceSettings(store);

        settings.Set("labels.addresses", """{"198.51.100.7":"My office","203.0.113.0/24":"Scanner\u001b network"}""", "pedro", "names");
        var labels = settings.Get("labels.addresses").AsObject();
        Assert.Equal("My office", labels["198.51.100.7"]!.GetValue<string>());
        Assert.Equal("Scanner� network", labels["203.0.113.0/24"]!.GetValue<string>());

        Assert.Throws<ArgumentException>(() => settings.Set("labels.addresses", """{"not-an-ip":"x"}""", "pedro", "bad"));
        Assert.Throws<ArgumentException>(() => settings.Set("labels.addresses", """{"203.0.113.0/33":"x"}""", "pedro", "bad"));
        Assert.Throws<ArgumentException>(() => settings.Set("labels.addresses", """{"010.0.0.1":"x"}""", "pedro", "bad"));
    }

    [Fact]
    public void EventsOfNewKindsNeedNoSchemaChange()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var events = new EvidenceEvents(store);
        var detail = new JsonObject { ["status"] = 403, ["rule"] = "WP-PATH-001", ["path"] = "/wp-content/uploads/x.php\u001b" };

        Assert.True(events.Append(new(Now.AddMinutes(-3), "http.request-refused", "gateway", "203.0.113.5", "/wp-content/uploads/x.php", detail, "req-1")));
        Assert.False(events.Append(new(Now.AddMinutes(-3), "http.request-refused", "gateway", "203.0.113.5", "/wp-content/uploads/x.php", detail, "req-1")));

        var stored = Assert.Single(events.Query("http.request-refused", Now.AddHours(-1), Now));
        Assert.Equal("203.0.113.5", stored.Address);
        Assert.Equal("/wp-content/uploads/x.php�", stored.Detail["path"]!.GetValue<string>());
        Assert.Equal(403, stored.Detail["status"]!.GetValue<int>());
        Assert.Equal(("http.request-refused", 1L), Assert.Single(events.Kinds(Now.AddHours(-1), Now)));

        Assert.Throws<ArgumentException>(() => events.Append(new(Now, "HTTP Refused", "gateway", null, "x", [])));
        Assert.Throws<ArgumentException>(() => events.Append(new(Now, "http.x", "gateway", "not-an-ip", "x", [])));
        var big = new JsonObject();
        for (var i = 0; i < 40; i++) big[$"k{i}"] = new string('a', 300);
        Assert.Throws<ArgumentException>(() => events.Append(new(Now, "http.x", "gateway", null, "x", big)));
    }

    [Fact]
    public void EventsArePrunedByAge()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var events = new EvidenceEvents(store);
        events.Append(new(Now.AddDays(-100), "sql.login-failed", "sqlserver", null, "MSSQLSERVER", []));
        events.Append(new(Now.AddDays(-1), "sql.login-failed", "sqlserver", null, "MSSQLSERVER", []));

        var result = new EvidenceWriter(store).Prune(Now, new EvidenceLimits());

        Assert.Equal(1, result.EventRowsDeleted);
        Assert.Single(events.Query("sql.login-failed", Now.AddDays(-400), Now));
    }

    [Fact]
    public void NoPublicMethodAcceptsAStreamOrRawBytes()
    {
        // ADR 0007: request bodies are never stored. The structural form of that promise is that no
        // public entry point of this assembly can be handed one.
        var offenders = typeof(EvidenceStore).Assembly.GetExportedTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Concat<MethodBase>(t.GetConstructors()))
            .Where(m => m.GetParameters().Any(p => typeof(Stream).IsAssignableFrom(p.ParameterType) ||
                p.ParameterType == typeof(byte[]) || p.ParameterType == typeof(ReadOnlyMemory<byte>)))
            .Select(m => $"{m.DeclaringType!.Name}.{m.Name}")
            .ToArray();
        Assert.Empty(offenders);
    }
}
