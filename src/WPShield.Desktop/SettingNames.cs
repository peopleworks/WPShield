using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>
/// Short desktop titles for common settings. Other settings use their catalog key.
/// </summary>
internal static class SettingNames
{
    private static readonly Dictionary<string, (string Name, string Nombre)> Known =
        new(StringComparer.Ordinal)
        {
            ["retention.raw_days"] = ("Detailed records kept (days)", "Registros detallados que se guardan (días)"),
            ["retention.aggregate_days"] = ("Hourly counts and decisions kept (days)", "Recuentos por hora y decisiones que se guardan (días)"),
            ["retention.event_days"] = ("Other evidence kept (days)", "Otra evidencia que se guarda (días)"),
            ["retention.max_megabytes"] = ("Store size limit (MB)", "Límite de tamaño del almacén (MB)"),
            ["attacks.default_range"] = ("Attacks view opens with", "La vista Ataques se abre con"),
            [AddressLabels.SettingKey] = ("Address labels", "Etiquetas de direcciones"),
            ["mcp.detailed_records"] = ("MCP answers include names, paths and single attempts", "Las respuestas MCP incluyen nombres, rutas e intentos sueltos"),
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
