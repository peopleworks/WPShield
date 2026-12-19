using System.Globalization;
using System.Text.Json.Nodes;

namespace WPShield.Evidence;

public enum SettingEditorKind
{
    Json, Toggle, Number, Choice, HttpsUrl, StringList, AddressList, AddressTable, SiteList, Text
}

public enum SettingUnit { None, Days, Hours, Minutes, Megabytes, Tokens }

public sealed record SettingOption(string Value, string Meaning, string MeaningEs);

public sealed record SettingEditor(SettingEditorKind Kind, string ExampleJson, string DescriptionEs,
    int? Minimum = null, int? Maximum = null, SettingUnit Unit = SettingUnit.None, IReadOnlyList<SettingOption>? Options = null);

public enum SettingProblemCode
{
    Legacy, Boolean, WholeNumber, OutOfRange, Choice, ModelName, HttpsUrl, UrlLength, UrlCredentials, UrlSuffix, RelayBase,
    AddressList, AddressTable, SiteList, TooMany, InvalidAddress, CanonicalAddress, NetworkTooWide, SpecialAddress, LabelLength, SiteName,
    LoopbackOrHttpsUrl, RuleNameList, RuleName
}

public sealed record SettingProblem(SettingProblemCode Code, string English, int? Minimum = null, int? Maximum = null, string? Subject = null);

internal static class SettingDefinitions
{
    internal static SettingDefinition Create(string key, string description, JsonNode value, SettingEffect effect,
        SettingEditor editor, Func<JsonNode, SettingProblem?> validate) =>
        new(key, description, value, effect, node => validate(node)?.English) { Editor = editor, StructuredValidator = validate };

    /// <param name="confirmation">Where it is turned on, when only that place may do it; the example then shows what any editor may store.</param>
    internal static SettingDefinition Boolean(string key, string description, string es, SettingEffect effect, SettingConfirmation? confirmation = null) =>
        Create(key, description, JsonValue.Create(false), effect, new(SettingEditorKind.Toggle, confirmation is null ? "true" : "false", es),
            node => node is JsonValue v && v.TryGetValue<bool>(out _) ? null : new(SettingProblemCode.Boolean, "true or false")) with
        {
            Confirmation = confirmation
        };

    internal static SettingDefinition Number(string key, string description, string es, int value, int min, int max,
        SettingUnit unit = SettingUnit.None, bool invariantEnglish = false) =>
        Create(key, description, JsonValue.Create(value), SettingEffect.NextUse,
            new(SettingEditorKind.Number, value.ToString(CultureInfo.InvariantCulture), es, min, max, unit),
            node =>
            {
                var english = invariantEnglish ? string.Create(CultureInfo.InvariantCulture, $"a whole number from {min} to {max}")
                    : $"a whole number from {min} to {max}";
                if (node is not JsonValue v || !v.TryGetValue<int>(out var n))
                    return new(SettingProblemCode.WholeNumber, english, min, max);
                return n >= min && n <= max ? null : new(SettingProblemCode.OutOfRange, english, min, max);
            });

    internal static SettingDefinition Choice(string key, string description, string es, string value, string example,
        string expected, IReadOnlyList<SettingOption> options, SettingEffect effect = SettingEffect.NextUse) =>
        Create(key, description, JsonValue.Create(value), effect,
            new(SettingEditorKind.Choice, JsonValue.Create(example).ToJsonString(), es, Options: options),
            node => node is JsonValue v && v.TryGetValue<string>(out var selected) && options.Any(o => o.Value == selected)
                ? null : new(SettingProblemCode.Choice, expected));
}
