using WPShield.Evidence;

namespace WPShield.Analyst;

/// <summary>
/// What leaves the host for each provider (ADR 0010, section 7), in the operator's language. Printed by
/// <c>wpshield analyst status</c>, so the operator reads it before the first run; the desktop shows the
/// same text before its first run.
/// </summary>
internal static class ProviderDisclosure
{
    /// <summary>The environment variable each provider's key is read from. Never a setting, an argument or a file.</summary>
    public static string? KeyVariable(string provider) => provider switch
    {
        "anthropic" => "ANTHROPIC_API_KEY",
        OpenAIResponsesProvider.ProviderName => "OPENAI_API_KEY",
        "relay" => "RELAY_API_KEY",
        _ => null
    };

    public static IReadOnlyList<string> Lines(string provider, Uri? relayUrl, bool detailedRecords, bool spanish, bool hostDetails = false,
        Uri? ollamaUrl = null)
    {
        if (!AnalystSettings.Providers.Contains(provider))
            return [spanish
                ? "No hay proveedor elegido (analyst.provider), así que nada sale de este servidor."
                : "No provider is chosen (analyst.provider), so nothing leaves this host."];

        var lines = new List<string>
        {
            provider == OllamaProvider.ProviderName
                ? spanish ? "Lo que WPShield envía a Ollama cuando el analista se ejecuta:" : "What WPShield sends to Ollama when the analyst runs:"
                : spanish ? "Lo que sale de este servidor cuando el analista se ejecuta:" : "What leaves this host when the analyst runs:",
            spanish
                ? "  - las instrucciones del analista, su pregunta y cada resultado de herramienta que el modelo pida;"
                : "  - the analyst's instructions, your question, and every tool result the model asks for;",
            spanish
                ? "  - en esos resultados: conteos, direcciones de origen y sus redes, si sus propias reglas del firewall ya las bloquean y si están en la lista de bloqueo web, cobertura, qué inicios de sesión por Escritorio remoto llegaron tras muchos fallos desde su dirección y con cuántos fallos, cuántas instancias de SQL Server hay en marcha y cuántas no escriben sus inicios fallidos, decisiones de bloqueo, ajustes y sus etiquetas de direcciones, que nombran sus propias direcciones;"
                : "  - in those results: counts, source addresses and their networks, whether your own firewall rules already block them and whether they are on the web block list, coverage, which Remote Desktop logons came after many failed logons from their address and after how many, how many SQL Server instances run and how many do not write their failed logins, block decisions, settings, and your address labels, which name your own addresses;",
            detailedRecords
                ? spanish
                    ? "  - los nombres de cuenta probados (entre ellos cuentas reales de este servidor), los intentos y eventos sueltos, los nombres de los sitios y las rutas y agentes de usuario de los hallazgos web, las rutas que respondieron con un error a sus visitantes (con números e identificadores reemplazados, aunque un nombre o un código solo de letras se queda), quién pidió cada decisión y quién cambió cada ajuste, porque mcp.detailed_records es true."
                    : "  - the account names tried, SQL Server logins included (real ones on this server among them), individual attempts and events, site names and the paths and user agents of web findings, the routes that answered your visitors with an error (numbers and identifiers replaced, though a name or a code made only of letters stays), who requested each decision and who changed each setting, because mcp.detailed_records is true."
                : spanish
                    ? "  - ni nombres de cuenta ni intentos o eventos sueltos de inicio de sesión, porque mcp.detailed_records es false. Los hallazgos web sí salen uno por uno, con su hora, el número del sitio en IIS, la dirección, el método, el estado, la puntuación y las reglas, si se leyeron en vivo o detrás de un proxy, y si la dirección es de las que nunca cuentan en contra (su lista de permitidos entre ellas), pero sin nombres de sitio, rutas ni agentes de usuario. Las rutas que fallan salen como código de IIS, conteo, hora y número de sitio, sin la ruta."
                    : "  - no account names and no single logon attempts or events, because mcp.detailed_records is false. Web findings still go one by one, with their time, IIS site number, address, method, status, score and rules, whether they were read live or behind a proxy, and whether the address is one never counted against (your allow-list among them), but without site names, paths or user agents. Failing routes go as an IIS code, a count, a time and a site number, without the route.",
            hostDetails
                ? spanish
                    ? "  - también los nombres, rutas y direcciones del host, los orígenes de RDP y los nombres de sus reglas del firewall, porque mcp.host_details es true."
                    : "  - also host names, paths and addresses, RDP sources and the names of your firewall rules, because mcp.host_details is true."
                : spanish
                    ? "  - los datos del host incluyen conteos, veredictos y puertos; se ocultan los nombres, rutas y direcciones de detalle (mcp.host_details es false)."
                    : "  - host facts include counts, verdicts and ports; the detailed names, paths and addresses are withheld (mcp.host_details is false)."
        };

        lines.Add(spanish
            ? "  - los seguimientos incluyen preguntas y respuestas anteriores dentro de un límite. Esas respuestas pueden citar datos de una ejecución con otros permisos de detalle. Los resultados de herramientas se envían solo en la ejecución que los pidió."
            : "  - follow-ups include bounded earlier questions and answers. Those answers may quote data from a run with different detail settings. Tool results are sent only in the run that requested them.");

        if (provider == "anthropic")
        {
            lines.Add(spanish
                ? "Va a Anthropic, bajo los términos de su cuenta de la API. La clave se lee de ANTHROPIC_API_KEY y no se envía a ningún otro sitio."
                : "It goes to Anthropic, under your API terms. The key is read from ANTHROPIC_API_KEY and is sent nowhere else.");
        }
        else if (provider == OpenAIResponsesProvider.ProviderName)
        {
            lines.Add(spanish
                ? "Se envía a OpenAI bajo los términos de su cuenta de la API. WPShield solicita store: false en cada petición."
                : "It goes to OpenAI under your API account terms. WPShield requests store: false on every request.");
            lines.Add(spanish
                ? "Controles de datos de la API de OpenAI (consultados el 2026-11-30): https://developers.openai.com/api/docs/guides/your-data"
                : "OpenAI API data controls (checked 2026-11-30): https://developers.openai.com/api/docs/guides/your-data");
        }
        else if (provider == OllamaProvider.ProviderName)
        {
            var address = ollamaUrl ?? new Uri(AnalystSettings.DefaultOllamaUrl);
            var where = SecretScrubber.Scrub(address.AbsoluteUri.TrimEnd('/'), null, 200);
            lines.Add(AnalystSettings.IsOllamaLoopback(address)
                ? spanish
                    ? $"Con un modelo local en Ollama, nada sale de este servidor. El modelo se ejecuta en {where}."
                    : $"With a local model in Ollama, nothing leaves this server. The model runs at {where}."
                : spanish
                    ? $"La evidencia se envía a Ollama en {where}, un servidor que WPShield no controla."
                    : $"The evidence goes to Ollama at {where}, a host WPShield does not control.");
            lines.Add(spanish
                ? "Ollama no requiere clave. Un modelo local suele seguir peor las reglas y usar peor las herramientas que Anthropic u OpenAI. Revisa sus respuestas con más cuidado."
                : "Ollama needs no key. A local model usually follows rules and uses tools less well than Anthropic or OpenAI. Check its answers more carefully.");
        }
        else
        {
            var where = relayUrl?.ToString() ?? (spanish ? "(analyst.relay_url sin definir)" : "(analyst.relay_url is not set)");
            lines.Add(spanish
                ? $"Va al Relay de PeopleWorks en {where}, cuyo servidor lo contesta con una terminal Claude Code y las herramientas locales de esa terminal."
                : $"It goes to the PeopleWorks Relay at {where}, whose host answers it with a Claude Code terminal and that terminal's own local tools.");
            lines.Add(spanish
                ? "Lo que un texto inyectado en la evidencia puede hacer que esa terminal haga lo decide la configuración del Relay, no WPShield."
                : "What text injected into the evidence could make that terminal do is decided by the Relay's configuration, not by WPShield.");
            lines.Add(spanish
                ? "La clave se lee de RELAY_API_KEY. Su costo se cuenta como cero aquí, porque WPShield no lo paga; las ejecuciones sí cuentan."
                : "The key is read from RELAY_API_KEY. Its cost is counted as zero here, because WPShield does not pay it; its runs still count.");
        }
        lines.Add(spanish
            ? "El analista solo lee y recomienda. Nunca bloquea, desbloquea ni cambia un ajuste."
            : "The analyst only reads and recommends. It never blocks, unblocks or changes a setting.");
        return lines;
    }
}
