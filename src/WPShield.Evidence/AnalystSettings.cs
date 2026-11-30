using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace WPShield.Evidence;

/// <summary>
/// The <c>analyst.*</c> settings (ADR 0010, section 4): validated and audited like every other setting,
/// and read at each run. They hold only what is safe to show a model, because <c>list_settings</c>
/// returns every setting to one. The analyst reads provider keys from the account's environment or
/// Windows Credential Manager.
/// </summary>
public static partial class AnalystSettings
{
    public const string Enabled = "analyst.enabled";
    public const string Provider = "analyst.provider";
    public const string Model = "analyst.model";
    public const string Effort = "analyst.effort";
    public const string Language = "analyst.language";
    public const string RelayUrl = "analyst.relay_url";
    public const string OllamaUrl = "analyst.ollama_url";
    public const string OllamaContext = "analyst.ollama_context";
    public const string OllamaTimeoutMinutes = "analyst.ollama_timeout_minutes";
    public const string MaxToolCalls = "analyst.max_tool_calls";
    public const string DailyRuns = "analyst.daily_runs";
    public const string DailyInputTokens = "analyst.daily_input_tokens";

    public const string DefaultModel = "claude-opus-5-5";
    public const string DefaultEffort = "medium";
    public const string DefaultOllamaUrl = "http://127.0.0.1:11434";
    public const int DefaultOllamaContext = 32_768;
    public const int DefaultOllamaTimeoutMinutes = 15;
    public const int DefaultMaxToolCalls = 12;

    /// <summary>
    /// The most tool calls any run may make, whatever the setting says. Code that reads or shows a saved run uses this
    /// and not the setting: the run may have been made while the setting was higher.
    /// </summary>
    public const int ToolCallCeiling = 30;

    private static readonly IReadOnlyList<SettingOption> ProviderOptions =
    [
        new("", "No provider selected", "Sin proveedor"),
        new("anthropic", "Send directly to Anthropic (recommended)", "Enviar directamente a Anthropic (recomendado)"),
        new("openai", "Send directly to OpenAI", "Enviar directamente a OpenAI"),
        new("ollama", "Use Ollama (free). With a local model, evidence stays on the server. Usually weaker at following rules and using tools.",
            "Usar Ollama (gratis). Con un modelo local, la evidencia queda en el servidor. Suele seguir peor las reglas y usar peor las herramientas."),
        new("relay", "Send through the PeopleWorks Relay", "Enviar a través del Relay de PeopleWorks")
    ];

    private static readonly IReadOnlyList<SettingOption> EffortOptions =
    [
        new("low", "Less reasoning, lower cost", "Menos razonamiento y menor coste"),
        new("medium", "Balances reasoning and cost", "Equilibra razonamiento y coste"),
        new("high", "More reasoning at higher cost", "Más razonamiento y mayor coste"),
        new("xhigh", "Extra-high reasoning effort", "Esfuerzo de razonamiento muy alto"),
        new("max", "Maximum reasoning effort", "Máximo esfuerzo de razonamiento")
    ];

    private static readonly IReadOnlyList<SettingOption> LanguageOptions =
    [
        new("es", "Write in Spanish", "Escribir en español"),
        new("en", "Write in English", "Escribir en inglés")
    ];

    /// <summary>The providers the analyst offers. The empty string is "not chosen", the default.</summary>
    public static IReadOnlyList<string> Providers { get; } = [.. ProviderOptions.Select(o => o.Value).Where(value => value.Length > 0)];

    public static IReadOnlyList<string> Efforts { get; } = [.. EffortOptions.Select(o => o.Value)];

    public static IReadOnlyList<string> Languages { get; } = [.. LanguageOptions.Select(o => o.Value)];

    internal static IEnumerable<SettingDefinition> Definitions() =>
    [
        SettingDefinitions.Boolean(Enabled, "Whether the optional AI analyst may run. Off by default: nothing leaves the host until this is true, a provider is chosen and any required key is saved (wpshield analyst key set) or in the environment.",
            "Permite usar el analista opcional de IA. Desactivado por defecto: para enviar evidencia hay que activarlo, elegir un proveedor y, si requiere clave, guardarla (wpshield analyst key set) o definirla en el entorno.",
            SettingEffect.NextUse),
        SettingDefinitions.Choice(Provider, "Where the analyst sends the evidence it reads: anthropic, openai, ollama or relay. Empty until chosen.",
            "Destino de la evidencia que lee el analista: anthropic, openai, ollama o relay. Sin proveedor hasta que se elija uno.", "", "relay",
            "anthropic, openai, ollama or relay", ProviderOptions),
        SettingDefinitions.Create(Model, "The model the analyst asks. The report names the model that actually answered.",
            JsonValue.Create(DefaultModel), SettingEffect.NextUse, new(SettingEditorKind.Text, JsonValue.Create(DefaultModel).ToJsonString(),
                "Modelo que solicita el analista. El informe indica qué modelo respondió."),
            node => Text(node) is { } s && ModelPattern().IsMatch(s) ? null
                : new(SettingProblemCode.ModelName, "a model name of letters, digits, '.', '-', '_' or ':', with '/' between name components", 1, 100)),
        SettingDefinitions.Choice(Effort, "How much the model thinks on each turn: low, medium, high, xhigh or max. Higher costs more.",
            "Nivel de razonamiento del modelo en cada turno. Cuanto más alto, mayor coste.", DefaultEffort, DefaultEffort,
            "one of low, medium, high, xhigh, max", EffortOptions),
        SettingDefinitions.Choice(Language, "The language the analyst writes in: es or en.",
            "Idioma en el que escribe el analista.", "en", "en", "es or en", LanguageOptions),
        SettingDefinitions.Create(RelayUrl, "The PeopleWorks Relay's base address, https only, such as https://relay.example. Empty until set; there is no default host.",
            JsonValue.Create(""), SettingEffect.NextUse, new(SettingEditorKind.HttpsUrl, "\"https://relay.example\"",
                "Dirección base HTTPS del Relay de PeopleWorks. Se puede dejar vacía; no hay servidor por defecto."),
            node => Text(node) is { } s ? (s.Length == 0 ? null : RelayProblem(s)) : new(SettingProblemCode.HttpsUrl, "an https address")),
        SettingDefinitions.Create(OllamaUrl, "The Ollama base address. HTTP is allowed for 127.0.0.0/8, ::1 and localhost only. For any other host use HTTPS.",
            JsonValue.Create(DefaultOllamaUrl), SettingEffect.NextUse, new(SettingEditorKind.HttpsUrl, JsonValue.Create(DefaultOllamaUrl).ToJsonString(),
                "Dirección base de Ollama. HTTP solo se permite para 127.0.0.0/8, ::1 y localhost. Para cualquier otro host usa HTTPS."),
            node => OllamaProblem(Text(node))),
        SettingDefinitions.Number(OllamaContext, "Ollama context size in tokens. Default is unmeasured on a real run.",
            "Tamaño del contexto de Ollama en tokens. El valor predeterminado aún no se ha medido en una ejecución real.",
            DefaultOllamaContext, 8_192, 262_144, SettingUnit.Tokens),
        SettingDefinitions.Number(OllamaTimeoutMinutes, "Total time allowed for an Ollama run in minutes.",
            "Tiempo total permitido para una ejecución de Ollama en minutos.",
            DefaultOllamaTimeoutMinutes, 5, 60, SettingUnit.Minutes),
        SettingDefinitions.Number(MaxToolCalls, "Tool calls the analyst may make in one run. Each step resends the run so far, so input tokens, and the cost on a provider you pay, grow quickly. A run that uses them all ends with a partial analysis, marked as partial.",
            "Consultas a herramientas que el analista puede hacer en una ejecución. Cada paso reenvía lo anterior, así que los tokens de entrada, y el coste con un proveedor de pago, crecen rápido. Si las usa todas, termina con un análisis parcial, marcado como tal.",
            DefaultMaxToolCalls, 5, ToolCallCeiling),
        SettingDefinitions.Number(DailyRuns, "Analyst runs allowed per UTC day. A run past it is refused, never shortened.",
            "Ejecuciones del analista permitidas por día UTC. Al superar el límite se rechaza la ejecución; no se acorta.", 10, 1, 1000),
        SettingDefinitions.Number(DailyInputTokens, "Input tokens the analyst may spend per UTC day on a provider the operator pays. A run past it is refused, never shortened.",
            "Tokens de entrada que el analista puede gastar por día UTC con un proveedor de pago. Al superar el límite se rechaza la ejecución; no se acorta.",
            2_000_000, 10_000, 100_000_000, SettingUnit.Tokens),
    ];

    /// <summary>
    /// Why <paramref name="text"/> is not an acceptable Relay address, or null when it is. Only https,
    /// and no user name, password, query or fragment: a token written into the address would be kept in
    /// <c>settings_history</c> and returned to the model by <c>list_settings</c>.
    /// </summary>
    public static string? ValidateRelayUrl(string text) => RelayProblem(text)?.English;

    private static SettingProblem? RelayProblem(string text)
    {
        const int MaxLength = 200;
        const string Expected = "an absolute https address of at most 200 characters";
        if (text.Length > MaxLength) return new(SettingProblemCode.UrlLength, Expected, Maximum: MaxLength);
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)) return new(SettingProblemCode.HttpsUrl, Expected);
        if (uri.Scheme != Uri.UriSchemeHttps)
            return new(SettingProblemCode.HttpsUrl, "an https address: the evidence the analyst reads must not travel in clear text");
        if (uri.UserInfo.Length > 0)
            return new(SettingProblemCode.UrlCredentials, "an address without a user name or password: the key comes from RELAY_API_KEY, never from the address");
        if (uri.Query.Length > 0 || uri.Fragment.Length > 0) return new(SettingProblemCode.UrlSuffix, "an address without a query or fragment");
        if (uri.AbsolutePath.TrimEnd('/').EndsWith("/v1", StringComparison.OrdinalIgnoreCase))
            return new(SettingProblemCode.RelayBase, "the relay's base address, without /v1 (the analyst adds /v1/messages itself)");
        return null;
    }

    private static SettingProblem? OllamaProblem(string? text)
    {
        const int MaxLength = 200;
        const string Expected = "an absolute HTTPS address or an HTTP loopback address (127.0.0.0/8, ::1 or localhost)";
        if (text is { Length: > MaxLength }) return new(SettingProblemCode.UrlLength, Expected, Maximum: MaxLength);
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || uri.Host.Length == 0 ||
            (uri.Scheme != Uri.UriSchemeHttps && (uri.Scheme != Uri.UriSchemeHttp || !IsOllamaLoopback(uri))))
            return new(SettingProblemCode.LoopbackOrHttpsUrl, Expected);
        if (uri.UserInfo.Length > 0 || text!.Contains("://@", StringComparison.Ordinal))
            return new(SettingProblemCode.UrlCredentials, "an address without a user name or password");
        return uri.Query.Length > 0 || uri.Fragment.Length > 0
            ? new(SettingProblemCode.UrlSuffix, "an address without a query or fragment") : null;
    }

    /// <summary>Whether the Ollama address is permitted to use plain HTTP.</summary>
    public static bool IsOllamaLoopback(Uri uri) =>
        uri.IdnHost.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        (IPAddress.TryParse(uri.IdnHost, out var address) && IPAddress.IsLoopback(address));

    private static string? Text(JsonNode node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    [GeneratedRegex(@"\A(?=.{1,100}\z)[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*)*\z")]
    private static partial Regex ModelPattern();
}
