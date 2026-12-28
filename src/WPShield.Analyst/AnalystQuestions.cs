using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace WPShield.Analyst;

[Flags]
internal enum QuestionParameter { None = 0, Range = 1, Target = 2, SiteId = 4, FreeText = 8 }

internal sealed record AnalystQuestionInput(string? Range, string Target, string SiteId, string FreeText);

internal sealed record AnalystQuestion(AnalystRole Role, string? Subject, string Text);

internal sealed record AnalystQuestionTemplate(string Id, string TitleEn, string TitleEs, AnalystRole Role,
    QuestionParameter Parameters, string QuestionEn, string QuestionEs)
{
    public AnalystQuestion? Compose(AnalystQuestionInput input, bool spanish)
    {
        var target = "";
        var site = 0u;
        if (Parameters.HasFlag(QuestionParameter.Range) && !AnalystQuestions.Ranges.Contains(input.Range, StringComparer.Ordinal))
            return null;
        if (Parameters.HasFlag(QuestionParameter.Target) && !AnalystQuestions.TryTarget(input.Target, out target, guided: true))
            return null;
        if (Parameters.HasFlag(QuestionParameter.SiteId) &&
            (!uint.TryParse(input.SiteId.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out site) || site == 0))
            return null;
        if (Parameters.HasFlag(QuestionParameter.FreeText))
        {
            var text = input.FreeText.Trim();
            return text.Length is > 0 and <= AnalystLimits.MaxQuestionChars
                ? new(Role, null, ReportText.Line(text, AnalystLimits.MaxQuestionChars)) : null;
        }

        var question = (spanish ? QuestionEs : QuestionEn)
            .Replace("{range}", input.Range ?? "", StringComparison.Ordinal)
            .Replace("{target}", target, StringComparison.Ordinal)
            .Replace("{siteId}", site.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
        return new(Role, Role switch
        {
            AnalystRole.Digest => input.Range,
            AnalystRole.Daily => AnalystQuestions.DailyRange,
            AnalystRole.Investigate => target,
            _ => null
        }, question);
    }
}

internal static class AnalystQuestions
{
    public static IReadOnlyList<string> Ranges { get; } = Array.AsReadOnly<string>(["1h", "6h", "24h", "7d", "30d"]);

    /// <summary>The daily review always looks at one day.</summary>
    public const string DailyRange = "24h";

    /// <summary>The template the desktop's command center opens.</summary>
    public const string DailyId = "daily";

    public static IReadOnlyList<AnalystQuestionTemplate> Catalog { get; } = Array.AsReadOnly<AnalystQuestionTemplate>(
    [
        new(DailyId, "Daily review", "Revisión diaria", AnalystRole.Daily, QuestionParameter.None,
            "Write the daily review for the last 24 hours.", "Escribe la revisión diaria de las últimas 24 horas."),
        new("digest", "Digest", "Resumen", AnalystRole.Digest, QuestionParameter.Range,
            "Write the digest for the last {range}.", "Escribe el resumen de las últimas {range}."),
        new("compare-periods", "Have we improved?", "¿Hemos mejorado?", AnalystRole.Ask, QuestionParameter.Range,
            "Have things improved over the last {range}, compared with the {range} just before it? For failed Remote Desktop and SQL Server logons and for the web attack signals of each site, give both numbers and the change, and say which comparisons coverage makes unreliable. Then say what the evidence shows behind each change, such as addresses I blocked that stopped, and what it cannot tell.",
            "¿Hemos mejorado en las últimas {range} respecto a las {range} anteriores? De los inicios de sesión fallidos por Escritorio remoto y SQL Server y de las señales de ataque web de cada sitio, da los dos números y el cambio, y di qué comparaciones no son fiables por la cobertura. Después di qué muestra la evidencia detrás de cada cambio, como direcciones que bloqueé y dejaron de atacar, y qué no puede decir."),
        new("who-concentrates", "Concentration by source", "Concentración por origen", AnalystRole.Ask, QuestionParameter.Range,
            "Over the last {range}, which networks and addresses account for most failed logons and web attack signals? Rank them, say which appear in both, say where coverage gaps make the picture incomplete, and what the operator could do by hand.",
            "En las últimas {range}, ¿qué redes y direcciones concentran la mayoría de los inicios de sesión fallidos y las señales de ataque web? Ordénalas, indica cuáles aparecen en ambos grupos, qué huecos de cobertura dejan incompleto el análisis y qué podría hacer el operador a mano."),
        new("investigate-target", "Investigate a source", "Investigar un origen", AnalystRole.Investigate, QuestionParameter.Target,
            "Investigate {target}.", "Investiga {target}."),
        new("attacked-sites", "Most attacked sites", "Sitios más atacados", AnalystRole.Ask, QuestionParameter.Range,
            "Over the last {range}, which of my IIS sites were attacked most, and which had the most dangerous attacks? For the first ones, say what was tried, from how many addresses, whether the site answered any of it, and what I should check first. Say which sites' logs were not read.",
            "En las últimas {range}, ¿qué sitios de IIS recibieron más ataques y cuáles recibieron los más peligrosos? De los primeros, indica qué intentaron, desde cuántas direcciones, si el sitio respondió a algo y qué debo revisar primero. Indica de qué sitios no se leyeron los logs."),
        new("site-attacks", "Attacks on an IIS site", "Ataques a un sitio de IIS", AnalystRole.Ask, QuestionParameter.Range | QuestionParameter.SiteId,
            "For IIS site {siteId}, over the last {range}: what did attackers probe, did anything answer with a 2xx status, and what should the site's maintainer check?",
            "Para el sitio de IIS {siteId}, en las últimas {range}: ¿qué sondearon los atacantes, qué obtuvo una respuesta 2xx y qué debería revisar el responsable del sitio?"),
        new("failing-routes", "What is failing", "Qué está fallando", AnalystRole.Ask, QuestionParameter.Range,
            "Over the last {range}, which IIS sites and routes answered with server errors (5xx), with which IIS code, and what does each code point to? Then, which client errors (4xx) look like a broken page of mine rather than somebody probing? Say what to check first, and what these logs cannot show.",
            "En las últimas {range}, ¿qué sitios y rutas de IIS respondieron con errores del servidor (5xx), con qué código de IIS y a qué apunta cada código? Después, ¿qué errores de cliente (4xx) parecen una página mía rota y no alguien sondeando? Di qué revisar primero y qué no pueden mostrar estos registros."),
        new("what-to-block", "What to block next", "Qué bloquear ahora", AnalystRole.Ask, QuestionParameter.Range,
            "Over the last {range}, which networks and addresses still attack by Remote Desktop, SQL Server or the web and are not blocked by my own firewall rules? Order them by what blocking each one would remove, say when the whole /24 or /64 is worth it, and say which ones I should check before blocking.",
            "En las últimas {range}, ¿qué redes y direcciones siguen atacando por Escritorio remoto, SQL Server o la web y aún no bloquean mis propias reglas del firewall? Ordénalas por lo que quitaría bloquear cada una, di cuándo conviene la /24 o /64 completa y cuáles debería revisar antes de bloquear."),
        new("web-block", "Web block list", "Lista de bloqueo web", AnalystRole.Ask, QuestionParameter.None,
            "Using the web block list: which addresses qualify for my 'WPShield web' firewall rule, how many are not in it yet, is the rule on, does WPShield keep it up to date by itself, and is anything listed or refused that I should look at?",
            "Con la lista de bloqueo web: ¿qué direcciones califican para mi regla 'WPShield web' del firewall, cuántas aún no están en ella, está encendida la regla, WPShield la mantiene al día solo y hay algo en la lista o rechazado que deba revisar?"),
        new("host-health", "Host health and exposure", "Salud y exposición del host", AnalystRole.Ask, QuestionParameter.None,
            "Using the host facts: is this server healthy, did anybody log on over Remote Desktop after many failures from their address, what do the Windows Firewall rules leave open to any address, and what changed in its accounts, services and tasks? Order by risk.",
            "Con los datos del host: ¿está sano el servidor, entró alguien por Escritorio remoto tras muchos fallos desde su dirección, qué dejan abierto a cualquier dirección las reglas del Firewall de Windows y qué cambió en sus cuentas, servicios y tareas? Ordena los hallazgos por riesgo."),
        new("blind-spots", "Blind spots", "Puntos ciegos", AnalystRole.Ask, QuestionParameter.Range,
            "Over the last {range}, what could WPShield not see? For Windows logons, SQL Server logins and the IIS logs, say what was recorded, where nothing was, and whether SQL Server is set to write its failed logins. Then say what I should correct by hand, the one that hides most first.",
            "En las últimas {range}, ¿qué no pudo ver WPShield? De los inicios de sesión de Windows, los de SQL Server y los registros de IIS, di qué se registró, dónde no hay nada y si SQL Server está configurado para escribir sus inicios fallidos. Después di qué debo corregir a mano, primero lo que más oculta."),
        new("decisions-review", "Review Monitor decisions", "Revisar decisiones en Monitor", AnalystRole.Ask, QuestionParameter.Range,
            "Over the last {range}, compare the would-block and protected decisions with the attacks recorded. Which targets come back after their decisions expire, and which protected ones deserve a look?",
            "En las últimas {range}, compara las decisiones would-block y protected con los ataques registrados. ¿Qué orígenes vuelven cuando caducan sus decisiones y cuáles de los protegidos merecen revisión?"),
        new("free", "Your own question", "Tu propia pregunta", AnalystRole.Ask, QuestionParameter.FreeText, "", "")
    ]);

    public static bool TryTarget(string text, out string canonical, bool guided = false)
    {
        var value = text.Trim();
        canonical = "";
        if (value.Length > 64) return false;
        var slash = value.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0 && IPAddress.TryParse(value, out var ip))
        {
            canonical = (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
            return true;
        }
        if (slash <= 0 || !IPAddress.TryParse(value[..slash], out var host) ||
            !IPNetwork.TryParse(value, out var network) || !network.BaseAddress.Equals(host) ||
            (guided && network.PrefixLength != (host.AddressFamily == AddressFamily.InterNetwork ? 24 : 64)))
            return false;
        canonical = network.ToString();
        return true;
    }
}
