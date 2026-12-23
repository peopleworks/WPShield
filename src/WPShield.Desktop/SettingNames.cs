using WPShield.Evidence;
using WPShield.Evidence.Decisions;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>
/// Short desktop titles for the catalog's settings, in both languages. A key this build does not name uses its key.
/// </summary>
/// <remarks>
/// The settings list sorts each group by this title, so titles that belong together start with the same words.
/// </remarks>
internal static class SettingNames
{
    private static readonly Dictionary<string, (string Name, string Nombre)> Known =
        new(StringComparer.Ordinal)
        {
            [AnalystSettings.Enabled] = ("Analyst on", "Analista activado"),
            [AnalystSettings.Provider] = ("Provider", "Proveedor"),
            [AnalystSettings.Model] = ("Model", "Modelo"),
            [AnalystSettings.Effort] = ("Reasoning effort", "Nivel de razonamiento"),
            [AnalystSettings.Language] = ("Language of the answers", "Idioma de las respuestas"),
            [AnalystSettings.RelayUrl] = ("Relay: address", "Relay: dirección"),
            [AnalystSettings.OllamaUrl] = ("Ollama: address", "Ollama: dirección"),
            [AnalystSettings.OllamaContext] = ("Ollama: context (tokens)", "Ollama: contexto (tokens)"),
            [AnalystSettings.OllamaTimeoutMinutes] = ("Ollama: time limit (minutes)", "Ollama: tiempo límite (minutos)"),
            [AnalystSettings.MaxToolCalls] = ("Limit: tool calls per run", "Límite: consultas por ejecución"),
            [AnalystSettings.DailyRuns] = ("Limit: runs per day", "Límite: ejecuciones por día"),
            [AnalystSettings.DailyInputTokens] = ("Limit: input tokens per day", "Límite: tokens de entrada por día"),

            ["mcp.detailed_records"] = ("MCP answers include names, paths and single attempts", "Las respuestas MCP incluyen nombres, rutas e intentos sueltos"),
            ["mcp.host_details"] = ("MCP and the analyst name this server's sites, accounts and services",
                "MCP y el analista nombran los sitios, cuentas y servicios de este servidor"),

            [DefenseSettings.Mode] = ("Engine mode", "Modo del motor"),
            [DefenseSettings.Allow] = ("Allowed addresses", "Direcciones permitidas"),
            [DefenseSettings.IncludePrivate] = ("Include private networks", "Incluir redes privadas"),
            [DefenseSettings.FailuresPrefix + ".count"] = ("Failures from one address: attempts", "Fallos desde una dirección: intentos"),
            [DefenseSettings.FailuresPrefix + ".window_minutes"] = ("Failures from one address: period (minutes)", "Fallos desde una dirección: periodo (minutos)"),
            [DefenseSettings.FailuresPrefix + ".block_minutes"] = ("Failures from one address: decision lasts (minutes)", "Fallos desde una dirección: duración de la decisión (minutos)"),
            [DefenseSettings.NonexistentPrefix + ".count"] = ("Unknown accounts: accounts tried", "Cuentas inexistentes: cuentas probadas"),
            [DefenseSettings.NonexistentPrefix + ".window_minutes"] = ("Unknown accounts: period (minutes)", "Cuentas inexistentes: periodo (minutos)"),
            [DefenseSettings.NonexistentPrefix + ".block_minutes"] = ("Unknown accounts: decision lasts (minutes)", "Cuentas inexistentes: duración de la decisión (minutos)"),
            [DefenseSettings.NetworkPrefix + ".count"] = ("Failures from one network: addresses", "Fallos desde una red: direcciones"),
            [DefenseSettings.NetworkPrefix + ".window_minutes"] = ("Failures from one network: period (minutes)", "Fallos desde una red: periodo (minutos)"),
            [DefenseSettings.NetworkPrefix + ".block_minutes"] = ("Failures from one network: decision lasts (minutes)", "Fallos desde una red: duración de la decisión (minutos)"),
            [DefenseSettings.SharedAccountPrefix + ".addresses"] = ("One account from many addresses: addresses", "Una cuenta desde muchas direcciones: direcciones"),
            [DefenseSettings.SharedAccountPrefix + ".window_minutes"] = ("One account from many addresses: period (minutes)", "Una cuenta desde muchas direcciones: periodo (minutos)"),

            [WebSettings.ProxiedSites] = ("Sites behind a proxy", "Sitios detrás de un proxy"),
            [WebSettings.UnwatchedSites] = ("Sites left unread on purpose", "Sitios sin leer a propósito"),
            ["proposals.web_auto"] = ("Block list: applied by itself", "Lista de bloqueo: se aplica sola"),
            ["proposals.web_days"] = ("Block list: days read", "Lista de bloqueo: días consultados"),
            ["proposals.web_min_requests"] = ("Block list: requests needed to enter", "Lista de bloqueo: peticiones para entrar"),

            [OperatorRuleSettings.Names] = ("Your own block rules", "Reglas de bloqueo propias"),
            ["proposals.lookback_days"] = ("Decisions read (days)", "Decisiones consultadas (días)"),
            ["proposals.max_commands"] = ("Commands printed at most", "Máximo de comandos impresos"),
            ["proposals.network_rollup"] = ("Addresses that propose their whole network", "Direcciones que proponen su red completa"),
            ["proposals.observe_days"] = ("Observation before proposing (days)", "Observación antes de proponer (días)"),
            ["proposals.return_days"] = ("Returning target: days with attempts", "Destino reincidente: días con intentos"),
            ["proposals.review_days"] = ("Review date of each rule (days)", "Fecha de revisión de cada regla (días)"),
            ["proposals.still_active_hours"] = ("Active target: since its last decision (hours)", "Destino activo: desde su última decisión (horas)"),

            ["attacks.default_range"] = ("Attacks view opens with", "La vista Ataques se abre con"),
            [AddressLabels.SettingKey] = ("Address labels", "Etiquetas de direcciones"),

            ["retention.raw_days"] = ("Detailed records kept (days)", "Registros detallados que se guardan (días)"),
            ["retention.aggregate_days"] = ("Hourly counts and decisions kept (days)", "Recuentos por hora y decisiones que se guardan (días)"),
            ["retention.event_days"] = ("Other evidence kept (days)", "Otra evidencia que se guarda (días)"),
            ["retention.max_megabytes"] = ("Store size limit (MB)", "Límite de tamaño del almacén (MB)"),
        };

    internal static bool IsKnown(string key) => Known.ContainsKey(key);

    internal static string Name(string key, bool spanish) =>
        Known.TryGetValue(key, out var known) ? spanish ? known.Nombre : known.Name : DisplayText.Clean(key, 80);

    internal static string Effect(SettingEffect effect, bool spanish) => effect == SettingEffect.NextStart
        ? spanish
            ? "Al próximo arranque: se aplica cuando vuelva a arrancar el proceso que lo lee. Guardar aquí no reinicia nada ni cambia lo que ya está en marcha."
            : "Next start: applies the next time the process that reads it starts. Saving here restarts nothing and changes nothing already running."
        : spanish
            ? "Al próximo uso: se aplica la próxima vez que algo lo lea (una poda, una consulta, una vista que se abre). Guardar aquí no recarga nada."
            : "Next use: applies the next time something reads it (a pruning pass, a query, a view opening). Saving here reloads nothing.";
}
