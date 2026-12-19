using System.Net;

namespace WPShield.NetworkFilter.Tests;

public sealed class NetworkFilterServiceTests
{
    private readonly FakeWfpSession _session = new();
    private readonly RecordingSink _sink = new();
    private readonly ManualTimeProvider _time = new();

    [Fact]
    public void MonitorReportsOperatorAndLogRequestsWithoutOpeningWfp()
    {
        using var service = new NetworkFilterService(new NetworkFilterOptions { Blocks = [Ranges.Block("203.0.113.20")] },
            () => throw new InvalidOperationException("Monitor opened WFP."), _sink,
            new LockoutProbe(() => throw new InvalidOperationException("Monitor read the connections."),
                _ => throw new InvalidOperationException("Monitor read the logons.")));

        Assert.True(service.Start().Started);
        service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002");

        Assert.Equal(2, _sink.WithAction(NetworkFilterActions.WouldBlock).Count());
        Assert.Empty(_sink.WithAction(NetworkFilterActions.Blocked));
    }

    [Fact]
    public void BlockRefusesAnEmptyAllowListWithoutOpeningWfp()
    {
        using var service = new NetworkFilterService(new NetworkFilterOptions { Mode = NetworkFilterMode.Block },
            () => throw new InvalidOperationException("Opened WFP without an allow-list."), _sink, NobodyConnected);

        Assert.False(service.Start().Started);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void BlockRefusesWhenProbeCannotBeReadOrRemoved(bool removeFails)
    {
        var session = new FakeWfpSession { EnumerationSucceeds = removeFails, RejectDeletes = removeFails };
        using var service = new NetworkFilterService(
            new NetworkFilterOptions
            {
                Mode = NetworkFilterMode.Block,
                AllowList = [Ranges.Allow("203.0.113.1")],
                Blocks = [Ranges.Block("203.0.113.8")],
            },
            () => session, _sink, NobodyConnected, _time);

        Assert.False(service.Start().Started);
        Assert.Single(session.Added);
        Assert.True(session.Disposed);
        Assert.Empty(session.Filters);
    }

    [Fact]
    public void DynamicBlockExpiresAfterItsLastFindingAndLeavesOperatorBlock()
    {
        var operatorBlock = Ranges.Block("203.0.113.8");
        var source = Ranges.Ip("198.51.100.4");
        using var service = CreateService([operatorBlock]);

        Assert.True(service.Start().Started);
        Assert.Equal(BlockAddOutcome.Added, service.RequestBlock(source, "WP-SEC-002"));
        _time.Advance(TimeSpan.FromMinutes(59));
        Assert.Equal(BlockAddOutcome.Extended, service.RequestBlock(source, "WP-SEC-002"));
        _time.Advance(TimeSpan.FromMinutes(59));
        service.Maintain();
        Assert.Equal(2, _session.Filters.Count);
        _time.Advance(TimeSpan.FromMinutes(1));
        service.Maintain();

        Assert.Equal(operatorBlock, Assert.Single(_session.Filters.Values));
        var expired = Assert.Single(_sink.WithAction(NetworkFilterActions.Expired));
        Assert.Equal("WP-NET-001", expired.State["rule_id"]);
        Assert.Equal("WP-SEC-002", expired.State["requested_by"]);
        service.Dispose();
        Assert.Empty(_session.Filters);
    }

    [Fact]
    public void ASessionAndTheAllowListAreCheckedBeforeDynamicEnforcement()
    {
        var host = new FakeHost();
        using var service = CreateService([], host.Probe);

        Assert.True(service.Start().Started);
        host.Session("198.51.100.4");
        Assert.Null(service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002"));
        Assert.Equal(BlockAddOutcome.RefusedAllowListed, service.RequestBlock(Ranges.Ip("203.0.113.1"), "WP-SEC-002"));
        Assert.Empty(_session.Filters);
        Assert.Single(_sink.WithAction(NetworkFilterActions.RefusedRdpClient));
    }

    /// <summary>An attacker's own attempt is a connection: it neither stops Block nor escapes a block.</summary>
    [Fact]
    public void AConnectionWithoutASessionNeitherStopsBlockNorEscapesIt()
    {
        var host = new FakeHost();
        host.Session("203.0.113.1");
        host.Connected.Add(Ranges.Ip("198.51.100.4"));
        using var service = CreateService([], host.Probe);

        Assert.True(service.Start().Started);
        Assert.Equal(BlockAddOutcome.Added, service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002"));
        Assert.Single(_session.Filters);
    }

    [Fact]
    public void AnUnlistedSessionStopsBlockWithoutOpeningWfp()
    {
        var host = new FakeHost();
        host.Session("198.51.100.4");
        using var service = CreateService([], host.Probe, () => throw new InvalidOperationException("Opened WFP before the guard."));

        var outcome = service.Start();

        Assert.False(outcome.Started);
        Assert.Contains("198.51.100.4", outcome.Refusal, StringComparison.Ordinal);
    }

    /// <summary>Unsure is never narrower: every connection stops Block and escapes a block, as before the amendment.</summary>
    [Fact]
    public void WhenSessionsCannotBeCheckedEveryConnectionCountsAsOne()
    {
        var host = new FakeHost { Unchecked = "its logons could not be checked (access-denied)" };
        using var service = CreateService([], host.Probe);
        Assert.True(service.Start().Started);

        host.Connected.Add(Ranges.Ip("198.51.100.4"));
        Assert.Null(service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002"));
        Assert.Equal(BlockAddOutcome.Added, service.RequestBlock(Ranges.Ip("198.51.100.5"), "WP-SEC-002"));
        Assert.Single(_sink.WithAction(NetworkFilterActions.RefusedRdpClient));

        using var second = CreateService([], host.Probe, () => throw new InvalidOperationException("Opened WFP before the guard."));
        Assert.Contains("access-denied", second.Start().Refusal, StringComparison.Ordinal);
    }

    /// <summary>"Nobody could look" is not "nobody is there", for the port, the connections or the logons.</summary>
    [Theory]
    [InlineData("unreadable")]
    [InlineData("throws")]
    [InlineData("sessions-throw")]
    public void WhatCannotBeReadRefusesTheStartAndEveryDynamicBlock(string failure)
    {
        var fail = false;
        var probe = new LockoutProbe(
            () => !fail ? [] : failure switch
            {
                "unreadable" => null,
                "throws" => throw new InvalidOperationException("synthetic"),
                _ => [Ranges.Ip("198.51.100.4")],
            },
            _ => throw new InvalidOperationException("synthetic"));
        using var service = CreateService([], probe);
        Assert.True(service.Start().Started);

        fail = true;
        Assert.Null(service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002"));
        Assert.Empty(_session.Filters);

        using var second = CreateService([], probe, () => throw new InvalidOperationException("Opened WFP before the guard."));
        Assert.Contains("could not read who is connected", second.Start().Refusal, StringComparison.Ordinal);
    }

    [Fact]
    public void TheLogonsAreReadOnlyForAConnectedAddress()
    {
        var host = new FakeHost();
        using var service = CreateService([], host.Probe);
        Assert.True(service.Start().Started);
        host.Connected.Add(Ranges.Ip("203.0.113.1"));

        Assert.Equal(BlockAddOutcome.Added, service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002"));
        Assert.Equal(0, host.SessionReads);

        host.Connected.Add(Ranges.Ip("::ffff:198.51.100.5"));
        Assert.Equal(BlockAddOutcome.Added, service.RequestBlock(Ranges.Ip("198.51.100.5"), "WP-SEC-002"));
        Assert.Equal(1, host.SessionReads);
    }

    [Fact]
    public void AFailedExpirationClosesTheSessionAndLiftsEveryBlock()
    {
        using var service = CreateService([Ranges.Block("203.0.113.8")]);
        Assert.True(service.Start().Started);
        Assert.Equal(BlockAddOutcome.Added, service.RequestBlock(Ranges.Ip("198.51.100.4"), "WP-SEC-002"));
        _session.RejectDeletes = true;

        _time.Advance(TimeSpan.FromHours(1));
        service.Maintain();

        Assert.True(_session.Disposed);
        Assert.Empty(_session.Filters);
        Assert.Empty(_sink.WithAction(NetworkFilterActions.Expired));
        Assert.Single(_sink.WithAction(NetworkFilterActions.EnforcementFailed));
    }

    [Fact]
    public void NativeAddFailureDuringStartupClosesTheSessionAndDoesNotReportBlocks()
    {
        _session.RejectAdd = range => range.Equals(Ranges.Block("203.0.113.9"));
        using var service = CreateService([Ranges.Block("203.0.113.8"), Ranges.Block("203.0.113.9")]);

        Assert.False(service.Start().Started);
        Assert.True(_session.Disposed);
        Assert.Empty(_session.Filters);
        Assert.Empty(_sink.WithAction(NetworkFilterActions.Blocked));
    }

    private static LockoutProbe NobodyConnected => new(() => [], _ => new LockoutSessions([]));

    private NetworkFilterService CreateService(IReadOnlyList<IpRange> blocks, LockoutProbe? probe = null, Func<IWfpSession>? open = null) => new(
        new NetworkFilterOptions { Mode = NetworkFilterMode.Block, AllowList = [Ranges.Allow("203.0.113.1")], Blocks = blocks },
        open ?? (() => _session), _sink, probe ?? NobodyConnected, _time);

    /// <summary>Who is connected, and which of them hold a session; every one of them when <see cref="Unchecked"/> is set.</summary>
    private sealed class FakeHost
    {
        private readonly List<IPAddress> _sessions = [];

        internal List<IPAddress> Connected { get; } = [];

        internal string? Unchecked { get; init; }

        internal int SessionReads { get; private set; }

        internal LockoutProbe Probe => new(() => Connected, connected =>
        {
            SessionReads++;
            return new LockoutSessions(Unchecked is null ? [.. connected.Where(_sessions.Contains)] : connected, Unchecked);
        });

        internal void Session(string address)
        {
            Connected.Add(Ranges.Ip(address));
            _sessions.Add(Ranges.Ip(address));
        }
    }
}
