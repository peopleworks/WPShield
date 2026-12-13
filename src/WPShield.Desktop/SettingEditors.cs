using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>One row of the address table editor.</summary>
internal sealed class AddressLabelRow : Observable
{
    private string address;
    private string label;

    internal AddressLabelRow(string address = "", string label = "")
    {
        this.address = address;
        this.label = label;
    }

    public string Address { get => address; set => Set(ref address, value ?? ""); }

    public string Label { get => label; set => Set(ref label, value ?? ""); }
}

/// <summary>One row of the list editor.</summary>
internal sealed class ListItemRow : Observable
{
    private string value;

    internal ListItemRow(string value = "") => this.value = value;

    public string Value { get => value; set => Set(ref this.value, value ?? ""); }
}

internal abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}

/// <summary>
/// The editors of the settings window, chosen from the catalog and nothing else, so a setting added
/// to <see cref="SettingCatalog"/> later is listed and editable without a change here.
/// </summary>
/// <remarks>
/// The desktop never decides whether a value is acceptable. Every editor turns what was typed into
/// the JSON text <see cref="EvidenceSettings.Set"/> will receive, parses that text again, and asks the
/// catalog's own <see cref="SettingDefinition.Validate"/>; the window shows the catalog's answer. The
/// only refusals of its own are the ones a JSON value cannot represent: two rows for one address
/// (an object has one entry per key, so one of them would silently disappear) and text that is not
/// JSON in the raw editor.
/// </remarks>
internal static class SettingEditors
{
    internal static SettingEditorKind KindFor(JsonNode defaultValue) => defaultValue switch
    {
        JsonValue value => value.GetValueKind() switch
        {
            JsonValueKind.True or JsonValueKind.False => SettingEditorKind.Toggle,
            JsonValueKind.Number => SettingEditorKind.Number,
            JsonValueKind.String => SettingEditorKind.Text,
            _ => SettingEditorKind.Json
        },
        JsonObject map when map.All(p => IsString(p.Value)) => SettingEditorKind.AddressTable,
        JsonArray list when list.All(IsString) => SettingEditorKind.StringList,
        _ => SettingEditorKind.Json
    };

    /// <summary>
    /// The default's editor, unless the current value does not have that shape - written by a newer
    /// build, or by hand - in which case it is edited as JSON rather than misread.
    /// </summary>
    internal static SettingEditorKind KindFor(SettingDefinition definition, JsonNode? current)
    {
        var kind = definition.Editor?.Kind ?? KindFor(definition.Default);
        return Fits(definition, kind, current ?? definition.Default) ? kind : SettingEditorKind.Json;
    }

    internal static bool IsList(SettingEditorKind kind) =>
        kind is SettingEditorKind.StringList or SettingEditorKind.AddressList or SettingEditorKind.SiteList;

    internal static bool Fits(SettingDefinition definition, SettingEditorKind kind, JsonNode node) => kind switch
    {
        SettingEditorKind.Toggle => node is JsonValue v && v.GetValueKind() is JsonValueKind.True or JsonValueKind.False,
        SettingEditorKind.Number => node is JsonValue v && v.GetValueKind() == JsonValueKind.Number,
        SettingEditorKind.Text or SettingEditorKind.HttpsUrl => IsString(node),
        SettingEditorKind.Choice => IsString(node) && definition.Editor?.Options?.Any(o => o.Value == node.GetValue<string>()) == true,
        SettingEditorKind.AddressTable => node is JsonObject map && map.All(p => IsString(p.Value)),
        _ when IsList(kind) => node is JsonArray list && list.All(IsString),
        _ => true
    };

    private static bool IsString(JsonNode? node) => node is JsonValue v && v.GetValueKind() == JsonValueKind.String;

    internal static IReadOnlyList<AddressLabelRow> Rows(JsonObject map) =>
        map.Select(p => new AddressLabelRow(p.Key, p.Value!.GetValue<string>())).ToArray();

    internal static IReadOnlyList<ListItemRow> Items(JsonArray list) =>
        list.Select(e => new ListItemRow(e!.GetValue<string>())).ToArray();

    /// <summary>
    /// The table as a JSON object, in row order. A row left entirely blank is not a row; a row with
    /// only one of its two cells is kept, so the catalog says what is missing. Returns the address
    /// that appears twice instead, because an object would keep only one of them.
    /// </summary>
    internal static (JsonObject? Value, string? Duplicate) Table(IEnumerable<AddressLabelRow> rows, bool legacy = true)
    {
        var map = new JsonObject();
        foreach (var row in rows)
        {
            var address = legacy ? row.Address.Trim() : row.Address;
            var label = legacy ? row.Label.Trim() : row.Label;
            if (legacy && address.Length == 0 && label.Length == 0) continue;
            if (map.ContainsKey(address)) return (null, address);
            map[address] = label;
        }
        return (map, null);
    }

    /// <summary>The list as a JSON array, in row order, blank rows left out.</summary>
    internal static JsonArray List(IEnumerable<ListItemRow> rows, bool legacy = true)
    {
        var list = new JsonArray();
        foreach (var row in rows)
        {
            var value = legacy ? row.Value.Trim() : row.Value;
            if (!legacy || value.Length > 0) list.Add(value);
        }
        return list;
    }

    /// <summary>
    /// What the catalog says about this exact JSON text: <see langword="null"/> when it would be
    /// accepted, otherwise the catalog's own description of what it expects.
    /// </summary>
    internal static bool TryParse(string json, out JsonNode? node)
    {
        try
        {
            node = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false });
            return true;
        }
        catch (JsonException)
        {
            node = null;
            return false;
        }
    }
}

/// <summary>The edit of one setting: what the operator typed, the JSON it becomes, and whether it may be saved.</summary>
internal sealed class SettingEdit
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private readonly bool spanish;
    private readonly SettingPresentation presentation;
    private readonly SettingEditorKind shaped;
    private bool asJson;
    private bool toggle;
    private string text = "";
    private string reason = "";

    internal SettingEdit(SettingDefinition definition, JsonNode? current, bool spanish)
    {
        Definition = definition;
        this.spanish = spanish;
        presentation = new(spanish);
        Current = current;
        shaped = SettingEditors.KindFor(definition, current);
        CurrentJson = current?.ToJsonString();
        // Subscribed first, so every row Load adds - now or after a switch back from JSON - is watched once.
        Addresses.CollectionChanged += OnRowsChanged;
        Items.CollectionChanged += OnRowsChanged;
        Load(current ?? definition.Default);
    }

    /// <summary>Raised on every change to the value or the reason, so the window can redraw the checks.</summary>
    internal event EventHandler? Edited;

    internal SettingDefinition Definition { get; }

    /// <summary>The editor in use: the one the setting's shape chose, or JSON when the operator switched to it.</summary>
    internal SettingEditorKind Kind => asJson ? SettingEditorKind.Json : shaped;

    /// <summary>
    /// Whether the shaped editor can be swapped for raw JSON. An empty default (<c>{}</c>, <c>[]</c>)
    /// does not say what its entries are, so a later setting whose entries are not text - a number
    /// per rule, say - would be impossible to enter in the table or the list without this.
    /// </summary>
    internal bool CanSwitchToJson => shaped != SettingEditorKind.Json;

    internal bool AsJson => asJson;

    /// <summary>The value read from the store, or <see langword="null"/> when the store was not read.</summary>
    internal JsonNode? Current { get; }

    internal string? CurrentJson { get; }

    internal ObservableCollection<AddressLabelRow> Addresses { get; } = [];

    internal ObservableCollection<ListItemRow> Items { get; } = [];

    internal bool Toggle
    {
        get => toggle;
        set { toggle = value; OnEdited(); }
    }

    /// <summary>The text of the number, text and JSON editors.</summary>
    internal string Text
    {
        get => text;
        set { text = value ?? ""; OnEdited(); }
    }

    internal string Reason
    {
        get => reason;
        set { reason = value ?? ""; OnEdited(); }
    }

    internal bool HasReason => !string.IsNullOrWhiteSpace(reason);

    internal void Step(int direction)
    {
        if (Kind != SettingEditorKind.Number || Definition.Editor is not { Minimum: int min, Maximum: int max }) return;
        var next = long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
            ? value < min ? min : value > max ? max : Math.Clamp(value + direction, min, max)
            : Definition.Default.GetValue<int>();
        Text = next.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// The JSON text the editor would store, or <see langword="null"/>, and why it would be refused:
    /// the catalog's own words, or what JSON cannot represent.
    /// </summary>
    internal (string? Json, string? Problem) Proposed()
    {
        string json;
        switch (Kind)
        {
            case SettingEditorKind.Toggle:
                json = toggle ? "true" : "false";
                break;
            case SettingEditorKind.Number:
                // Non-numeric input still goes to the catalog, as a JSON string.
                var trimmed = text.Trim();
                json = IsJsonNumber(trimmed) ? trimmed : JsonValue.Create(trimmed).ToJsonString();
                break;
            case SettingEditorKind.Text:
            case SettingEditorKind.Choice:
            case SettingEditorKind.HttpsUrl:
                json = JsonValue.Create(Definition.Editor is null ? text.Trim() : text).ToJsonString();
                break;
            case SettingEditorKind.AddressTable:
                var (table, duplicate) = SettingEditors.Table(Addresses, Definition.Editor is null);
                if (table is null)
                    return (null, L($"'{DisplayText.Clean(duplicate, 64)}' appears in two rows; keep one.",
                        $"'{DisplayText.Clean(duplicate, 64)}' aparece en dos filas; deje una."));
                json = table.ToJsonString();
                break;
            case var list when SettingEditors.IsList(list):
                json = SettingEditors.List(Items, Definition.Editor is null).ToJsonString();
                break;
            default:
                if (text.Length > EvidenceSettings.MaxValueBytes) return (null, TooLong());
                if (!SettingEditors.TryParse(text, out var node))
                    return (null, L("Use valid JSON without repeated property names.", "Usa JSON válido sin nombres de propiedad repetidos."));
                if (node is null) return (null, L("Expected a value, not null.", "Se espera un valor, no null."));
                json = node.ToJsonString();
                break;
        }
        if (json.Length > EvidenceSettings.MaxValueBytes) return (json, TooLong());
        var proposed = JsonNode.Parse(json)!;
        var problem = Definition.ValidateDetailed(proposed);
        if (problem is not null) return (json, presentation.Problem(Definition.Editor, problem));
        // On already is not being turned on here: only the change to on belongs to its own confirmation.
        return Definition.NeedsConfirmation(proposed) is { } where && json != CurrentJson
            ? (json, L("Not from here: " + where.English + ".", "Desde aquí no: " + where.Spanish + "."))
            : (json, null);
    }

    private string TooLong() => L($"Use at most {EvidenceSettings.MaxValueBytes} bytes of JSON.",
        $"Usa como máximo {EvidenceSettings.MaxValueBytes} bytes de JSON.");

    /// <summary>Whether the value differs from the one read. Always true when nothing was read.</summary>
    internal bool Changed => Proposed().Json is { } json && json != CurrentJson;

    internal bool CanSave(bool writable) => CanSave(writable, Proposed());

    internal bool CanSave(bool writable, (string? Json, string? Problem) proposal) =>
        writable && Current is not null && HasReason && proposal is { Json: not null, Problem: null } && proposal.Json != CurrentJson;

    internal bool CanReset(bool writable, bool isDefault) => writable && Current is not null && !isDefault && HasReason;

    internal void AddAddress(string address = "") => Addresses.Add(new AddressLabelRow(address));

    /// <summary>
    /// Switches between the shaped editor and raw JSON. Switching to JSON carries the value as it is
    /// being edited; switching back succeeds only when the JSON has the shaped editor's form, so
    /// nothing typed is silently dropped. Returns whether the switch happened.
    /// </summary>
    internal bool TrySetJson(bool json)
    {
        // A value that is already edited as JSON has no other editor to go to.
        if (!CanSwitchToJson) return json;
        if (json == asJson) return true;
        if (json)
        {
            var (proposed, _) = Proposed();
            if (proposed is null) return false;
            text = JsonNode.Parse(proposed)!.ToJsonString(Indented);
            asJson = true;
        }
        else
        {
            if (text.Length > EvidenceSettings.MaxValueBytes || !SettingEditors.TryParse(text, out var node) ||
                node is null || !SettingEditors.Fits(Definition, shaped, node)) return false;
            asJson = false;
            Load(node);
        }
        OnEdited();
        return true;
    }

    /// <summary>Fills the shaped editor with a value that has its shape.</summary>
    private void Load(JsonNode value)
    {
        switch (Kind)
        {
            case SettingEditorKind.Toggle:
                toggle = value.GetValue<bool>();
                break;
            case SettingEditorKind.Number:
                text = value.ToJsonString();
                break;
            case SettingEditorKind.Text:
            case SettingEditorKind.Choice:
            case SettingEditorKind.HttpsUrl:
                text = value.GetValue<string>();
                break;
            case SettingEditorKind.AddressTable:
                Addresses.Clear();
                foreach (var row in SettingEditors.Rows((JsonObject)value)) Addresses.Add(row);
                break;
            case var list when SettingEditors.IsList(list):
                Items.Clear();
                foreach (var row in SettingEditors.Items((JsonArray)value)) Items.Add(row);
                break;
            default:
                text = value.ToJsonString(Indented);
                break;
        }
    }

    internal void AddItem(string value = "") => Items.Add(new ListItemRow(value));

    private static bool IsJsonNumber(string text)
    {
        if (text.Length == 0) return false;
        try { return JsonNode.Parse(text) is JsonValue v && v.GetValueKind() == JsonValueKind.Number; }
        catch (JsonException) { return false; }
    }

    private void OnRowsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        foreach (var row in e.NewItems?.OfType<INotifyPropertyChanged>() ?? []) row.PropertyChanged += OnRowChanged;
        foreach (var row in e.OldItems?.OfType<INotifyPropertyChanged>() ?? []) row.PropertyChanged -= OnRowChanged;
        OnEdited();
    }

    private void OnRowChanged(object? sender, PropertyChangedEventArgs e) => OnEdited();

    private void OnEdited() => Edited?.Invoke(this, EventArgs.Empty);

    private string L(string english, string es) => spanish ? es : english;
}
