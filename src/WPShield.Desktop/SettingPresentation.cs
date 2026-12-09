using System.Text.Json;
using System.Text.Json.Nodes;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;

namespace WPShield.Desktop;

internal sealed class SettingPresentation(bool spanish)
{
    internal string Toggle(bool on) => on ? L("On (true)", "Activado (true)") : L("Off (false)", "Desactivado (false)");

    internal string Option(SettingOption option)
    {
        var meaning = L(option.Meaning, option.MeaningEs);
        return option.Value.Length == 0 ? meaning : $"{option.Value} — {meaning}";
    }

    internal string Help(SettingEditor editor) => editor.Kind switch
    {
        SettingEditorKind.Number => L($"{editor.Minimum} to {editor.Maximum}", $"{editor.Minimum} a {editor.Maximum}") + Unit(editor.Unit),
        SettingEditorKind.AddressList => L(
            $"One address or network per row; no wider than /{AddressRanges.MinIPv4Prefix} (IPv4) or /{AddressRanges.MinIPv6Prefix} (IPv6).",
            $"Una dirección o red por fila; no más ancha que /{AddressRanges.MinIPv4Prefix} (IPv4) o /{AddressRanges.MinIPv6Prefix} (IPv6)."),
        SettingEditorKind.SiteList => L("Type a site name or choose one from the last recorded IIS snapshot.",
            "Escribe un nombre de sitio o elige uno de la última instantánea de IIS guardada."),
        _ => ""
    };

    internal string Problem(SettingEditor? editor, SettingProblem problem)
    {
        var min = problem.Minimum;
        var max = problem.Maximum;
        var subject = DisplayText.Clean(problem.Subject, 64);
        var instruction = problem.Code switch
        {
            SettingProblemCode.Boolean => L("Use true or false", "Usa true o false"),
            SettingProblemCode.WholeNumber or SettingProblemCode.OutOfRange =>
                L($"Use a whole number from {min} to {max}", $"Usa un número entero de {min} a {max}"),
            SettingProblemCode.Choice => L("Choose a value from the list", "Elige un valor de la lista"),
            SettingProblemCode.ModelName =>
                L($"Use a model name of {min} to {max} characters. Start each component with a letter or digit, use letters, digits, '.', '-', '_' or ':', and separate components with '/'",
                  $"Usa un nombre de modelo de {min} a {max} caracteres. Empieza cada componente con una letra o un dígito, usa letras, dígitos, '.', '-', '_' o ':' y separa los componentes con '/'"),
            SettingProblemCode.LoopbackOrHttpsUrl => L("Use a complete HTTPS address, or HTTP with 127.0.0.0/8, ::1 or localhost.",
                "Usa una dirección HTTPS completa, o HTTP con 127.0.0.0/8, ::1 o localhost."),
            SettingProblemCode.HttpsUrl => L("Use a complete address starting with https://", "Usa una dirección completa que empiece con https://"),
            SettingProblemCode.UrlLength => L($"Use an address of at most {max} characters", $"Usa una dirección de hasta {max} caracteres"),
            SettingProblemCode.UrlCredentials => L("Remove the user name and password from the address", "Quita el nombre de usuario y la contraseña de la dirección"),
            SettingProblemCode.UrlSuffix => L("Remove the query or fragment from the address", "Quita la consulta o el fragmento de la dirección"),
            SettingProblemCode.RelayBase => L("Use the relay's base address without /v1", "Usa la dirección base del Relay sin /v1"),
            SettingProblemCode.AddressList => L("Enter one IP address or network per row", "Escribe una dirección IP o red por fila"),
            SettingProblemCode.AddressTable => L("Enter an IP address or network and a label in each row", "Escribe una dirección IP o red y una etiqueta en cada fila"),
            SettingProblemCode.SiteList => L("Enter one IIS site name per row", "Escribe un nombre de sitio IIS por fila"),
            SettingProblemCode.RuleNameList => L("Enter one firewall rule name per row", "Escribe un nombre de regla del firewall por fila"),
            SettingProblemCode.TooMany => L($"Remove entries until there are at most {max}", $"Quita entradas hasta que queden como máximo {max}"),
            SettingProblemCode.InvalidAddress => subject.Length == 0
                ? L("Fill in the IP address or network", "Rellena la dirección IP o red")
                : L($"'{subject}' is not an IP address or network. Use a valid address or network",
                    $"'{subject}' no es una dirección IP ni una red. Usa una dirección o red válida"),
            SettingProblemCode.CanonicalAddress => subject.Length == 0
                ? L("Fill in the IP address or network", "Rellena la dirección IP o red")
                : L($"'{subject}' is not in canonical form. Use the network's base address for a prefix",
                    $"'{subject}' no está en formato canónico. Si indicas un prefijo, usa la dirección base de la red"),
            SettingProblemCode.NetworkTooWide =>
                L($"{subject} is wider than /{min}. Use the network you really mean",
                    $"{subject} es más ancha que /{min}. Usa la red que de verdad quieres"),
            SettingProblemCode.SpecialAddress => L($"'{subject}' is reserved. Use an address the engine can act on",
                $"'{subject}' es una dirección reservada. Usa una dirección sobre la que pueda actuar el motor"),
            SettingProblemCode.LabelLength => L($"Enter a label of {min} to {max} characters", $"Escribe una etiqueta de {min} a {max} caracteres"),
            SettingProblemCode.RuleName => L($"Enter a rule name of {min} to {max} characters without control characters",
                $"Escribe un nombre de regla de {min} a {max} caracteres y sin caracteres de control"),
            SettingProblemCode.SiteName => L($"Enter an IIS site name of {min} to {max} characters without control characters",
                $"Escribe un nombre de sitio IIS de {min} a {max} caracteres y sin caracteres de control"),
            _ => L("Expected ", "Se espera: ") + DisplayText.Clean(problem.English, 200)
        };
        if (editor is null) return instruction + ".";
        var example = JsonNode.Parse(editor.ExampleJson)!;
        var shown = example is JsonArray { Count: 1 } list ? Value(list[0]!, 80) : Value(example, 80);
        return instruction + L($", for example {shown}.", $", por ejemplo {shown}.");
    }

    internal string Value(JsonNode node, int limit) => DisplayText.Clean(node switch
    {
        JsonArray list => "[" + Join(list.Take(3).Select(item => item is null ? "null" : Value(item, 36)), list.Count) + "]",
        JsonObject map => "{" + Join(map.Take(3).Select(p => $"{DisplayText.Clean(p.Key, 36)}: " +
            (p.Value is null ? "null" : Value(p.Value, 36))), map.Count) + "}",
        JsonValue value when value.GetValueKind() == JsonValueKind.String =>
            value.GetValue<string>() is { Length: > 0 } text ? text : L("(empty)", "(vacío)"),
        _ => node.ToJsonString()
    }, limit);

    internal string Preview(SettingDefinition definition, JsonNode oldValue, JsonNode newValue)
    {
        var when = definition.Effect == SettingEffect.NextStart
            ? L("takes effect on the next start", "surte efecto al próximo arranque")
            : L("takes effect at its next use", "surte efecto en su próximo uso");
        var oldText = definition.Editor?.Kind == SettingEditorKind.HttpsUrl && definition.Validate(oldValue) is not null
            ? L("(invalid address)", "(dirección inválida)") : Value(oldValue, 72);
        var newText = Value(newValue, 72);
        var hiddenChange = oldText == newText ? L(" (values shortened or cleaned)", " (valores abreviados o limpiados)") : "";
        return $"{DisplayText.Clean(definition.Key, 80)}: {oldText} → {newText}{hiddenChange} · {when}";
    }

    private static string Join(IEnumerable<string> first, int count) =>
        string.Join(", ", first) + (count > 3 ? ", …" : "");

    private string Unit(SettingUnit unit) => unit switch
    {
        SettingUnit.Days => L(" days", " días"),
        SettingUnit.Hours => L(" hours", " horas"),
        SettingUnit.Minutes => L(" minutes", " minutos"),
        SettingUnit.Megabytes => " MB",
        SettingUnit.Tokens => " tokens",
        _ => ""
    };

    private string L(string english, string es) => spanish ? es : english;
}
