using WPShield.Evidence;

namespace WPShield.WebEvidence;

/// <summary>
/// Counts failing routes in bounded memory. When it is full, the half seen least is dropped, so a scan of thousands of
/// addresses that do not exist cannot push out the route that keeps failing. A dropped route starts again from zero, which
/// is why a count is a minimum.
/// </summary>
internal sealed class RouteCounter(int capacity)
{
    private readonly Dictionary<(string Path, int Status, int? SubStatus), (long Requests, DateTimeOffset Last)> routes = [];

    /// <summary>Something was counted since the last <see cref="Busiest"/> that was written.</summary>
    public bool Changed { get; private set; }

    public void Seed(IEnumerable<WebRouteCounts> stored)
    {
        foreach (var route in stored) routes[(route.Path, route.Status, route.SubStatus)] = (route.Requests, route.Last);
    }

    public void Add(string path, int status, int? subStatus, DateTimeOffset time)
    {
        var key = (path, status, subStatus);
        if (!routes.TryGetValue(key, out var counts) && routes.Count >= capacity)
            foreach (var least in Ranked().Skip(capacity / 2).Select(r => r.Key).ToArray()) routes.Remove(least);
        routes[key] = (counts.Requests + 1, time > counts.Last ? time : counts.Last);
        Changed = true;
    }

    public IReadOnlyList<WebRouteCounts> Busiest() => [.. Ranked().Take(WebEvidenceWriter.RoutesKept)
        .Select(r => new WebRouteCounts(r.Key.Path, r.Key.Status, r.Key.SubStatus, r.Value.Requests, r.Value.Last))];

    public void MarkWritten() => Changed = false;

    private IEnumerable<KeyValuePair<(string Path, int Status, int? SubStatus), (long Requests, DateTimeOffset Last)>> Ranked() =>
        routes.OrderByDescending(r => r.Value.Requests).ThenByDescending(r => r.Value.Last).ThenBy(r => r.Key.Path, StringComparer.Ordinal);
}
