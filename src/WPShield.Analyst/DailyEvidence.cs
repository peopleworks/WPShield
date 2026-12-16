using System.Text.Json;
using System.Text.Json.Nodes;

namespace WPShield.Analyst;

/// <summary>A reading of the daily review that never answered, and why: it was not made, or every call to it failed.</summary>
internal sealed record DailyGap(DailyReading Reading, bool Failed);

/// <summary>
/// Which readings of <see cref="AnalystPrompts.DailyPlan"/> a daily review never got (ADR 0010, amendment 15). The model
/// chooses its calls, so a review can end in a table that says FINE about an area nobody read. This is decided only from the
/// calls the store recorded, never from the model's text, so it holds whatever the answer says.
/// </summary>
/// <remarks>
/// What it cannot see: tool results are not stored, so a reading that answered with a stale or partial result counts as
/// read. The instructions tell the model to say UNKNOWN there; this check does not.
/// </remarks>
internal static class DailyEvidence
{
    /// <summary>The planned readings this report never got. Empty for every role but the daily review.</summary>
    public static IReadOnlyList<DailyGap> Gaps(AnalystReport report) => Gaps(report.Role, report.ToolCalls);

    /// <inheritdoc cref="Gaps(AnalystReport)"/>
    public static IReadOnlyList<DailyGap> Gaps(string role, IReadOnlyList<AnalystReportToolCall> calls)
    {
        if (role != AnalystPrompts.RoleName(AnalystRole.Daily)) return [];
        var gaps = new List<DailyGap>();
        foreach (var reading in AnalystPrompts.DailyPlan)
        {
            var made = calls.Where(call => Matches(reading, call)).ToArray();
            if (made.Length == 0) gaps.Add(new(reading, Failed: false));
            else if (made.All(call => call.IsError)) gaps.Add(new(reading, Failed: true));
        }
        return gaps;
    }

    /// <summary>The rows of the table that a missing reading leaves unchecked, in the table's order.</summary>
    public static IReadOnlyList<string> UncheckedAreas(IReadOnlyList<DailyGap> gaps, bool spanish)
    {
        var areas = AnalystPrompts.DailyAreas(spanish);
        return [.. gaps.SelectMany(gap => gap.Reading.Areas).Distinct().Order().Select(index => areas[index])];
    }

    /// <summary>
    /// The planned tool, asked about what the plan asks. A key the call leaves out takes the tool's default and is accepted;
    /// a limit may be any size. A different range or site is another reading.
    /// </summary>
    private static bool Matches(DailyReading reading, AnalystReportToolCall call)
    {
        if (!string.Equals(call.Name, reading.Tool, StringComparison.Ordinal)) return false;
        JsonObject? asked;
        try
        {
            asked = JsonNode.Parse(call.Arguments) as JsonObject;
        }
        catch (JsonException)
        {
            return false;
        }
        if (asked is null) return false;
        foreach (var (key, planned) in JsonNode.Parse(reading.Arguments)!.AsObject())
        {
            if (key == "limit") continue;
            if (asked.TryGetPropertyValue(key, out var given) && given is not null && !JsonNode.DeepEquals(given, planned)) return false;
        }
        return true;
    }
}
