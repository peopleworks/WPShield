using System.Text.Json.Nodes;

namespace WPShield.Evidence.Proposals;

/// <summary>
/// Which Windows Firewall rules are the operator's own, besides those of group <c>WPShield</c> and those whose name starts
/// with <c>WPShield</c>, which always count (ADR 0014, section 5 and amendment 5). One setting serves
/// <c>wpshield proposals</c>, the <c>firewall_blocks</c> fact and <c>wpshield host --live</c>, so they cannot disagree.
/// </summary>
/// <remarks>
/// A name says whose a rule is; it never decides what the rule does. A rule that matches is still read for what it is:
/// an allow rule is never counted as a block, and its addresses are checked like any other.
/// </remarks>
public static class OperatorRuleSettings
{
    public const string Names = "firewall.rule_names";
    public const int MaxNames = 20;
    public const int MaxNameLength = 64;

    internal static IEnumerable<SettingDefinition> Definitions() =>
    [
        SettingDefinitions.Create(Names,
            "Names of your own Windows Firewall block rules, besides group WPShield and names that start with WPShield, " +
            "which always count. Each entry matches a rule whose name is it or starts with it, without regard to case. " +
            "Read again within 15 minutes.",
            new JsonArray(), SettingEffect.NextUse, new(SettingEditorKind.StringList, """["Block RDP attackers"]""",
                "Nombres de tus propias reglas de bloqueo del Firewall de Windows, además del grupo WPShield y de los nombres que " +
                "empiezan por WPShield, que siempre cuentan. Cada entrada coincide con una regla que se llama así o cuyo nombre " +
                "empieza así, sin distinguir mayúsculas. Se relee en un máximo de 15 minutos."),
            Validate),
    ];

    /// <summary>
    /// The names in the stored value. A stored value the catalog would refuse - which no operator tool can write - reads
    /// as no extra names: the group and the prefix <c>WPShield</c> still count.
    /// </summary>
    public static IReadOnlyList<string> Read(EvidenceSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var value = settings.Get(Names);
        if (Validate(value) is not null) return [];
        return [.. value.AsArray().Select(entry => entry!.GetValue<string>().Trim()).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static SettingProblem? Validate(JsonNode node)
    {
        const string Expected = "a list of firewall rule names, for example [\"Block RDP attackers\"]";
        if (node is not JsonArray list) return new(SettingProblemCode.RuleNameList, Expected);
        if (list.Count > MaxNames) return new(SettingProblemCode.TooMany, $"at most {MaxNames} names", Maximum: MaxNames);
        foreach (var entry in list)
            if (entry is not JsonValue value || !value.TryGetValue<string>(out var name) || name.Trim().Length is 0 or > MaxNameLength
                || name.Any(char.IsControl))
                return new(SettingProblemCode.RuleName, $"{Expected}; each name 1 to {MaxNameLength} characters", 1, MaxNameLength);
        return null;
    }
}
