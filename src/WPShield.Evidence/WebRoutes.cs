namespace WPShield.Evidence;

/// <summary>How many requests one site answered with one status and substatus in one hour, added to what is stored.</summary>
/// <param name="SubStatus">
/// The IIS substatus, or <see langword="null"/> when the site's log has no <c>sc-substatus</c> field. Never 0 for that:
/// <c>500.0</c> is an answer of its own.
/// </param>
public sealed record WebStatusCounts(long SiteId, DateTimeOffset Hour, int Status, int? SubStatus, long Requests);

/// <summary>One failing route and how often it failed.</summary>
/// <param name="Path">A route pattern (ADR 0011, amendment 3), never a logged path: identifiers were replaced before it got here.</param>
public sealed record WebRouteCounts(string Path, int Status, int? SubStatus, long Requests, DateTimeOffset Last);

/// <summary>
/// The failing routes kept for one site and hour, or for one address there. A set <b>replaces</b> what is stored for its key:
/// which routes are the busiest changes while the hour goes on, so adding to the stored rows would keep every route that was ever
/// among them.
/// </summary>
/// <param name="Address"><see langword="null"/> for the site's own routes.</param>
/// <param name="ServerErrors">Which half of a site's routes this is: 5xx or 4xx. An address's set holds both, and this is not read.</param>
public sealed record WebRouteSet(long SiteId, DateTimeOffset Hour, string? Address, bool ServerErrors, IReadOnlyList<WebRouteCounts> Routes);

/// <summary>What IIS documents about a status and its substatus, in a few words, for the codes an operator meets.</summary>
/// <remarks>
/// Paraphrased from Microsoft's list of IIS status codes and from the ASP.NET Core Module's troubleshooting page. A code that
/// is not here has no meaning to offer, which a reader shows as nothing rather than as a guess.
/// </remarks>
public static class IisStatus
{
    private static readonly Dictionary<(int Status, int SubStatus), (string English, string Spanish)> Meanings = new()
    {
        [(401, 2)] = ("the server's authentication settings refused the logon", "la configuración de autenticación del servidor rechazó el acceso"),
        [(403, 4)] = ("HTTPS is required", "se exige HTTPS"),
        [(403, 14)] = ("no default document, and directory listing is off", "no hay documento predeterminado y el listado de carpetas está apagado"),
        [(403, 18)] = ("the URL cannot run in this application pool", "la URL no puede ejecutarse en este grupo de aplicaciones"),
        [(403, 502)] = ("dynamic IP restriction: too many requests from one address", "restricción dinámica de IP: demasiadas peticiones de una dirección"),
        [(404, 0)] = ("not found", "no existe"),
        [(404, 2)] = ("an ISAPI or CGI restriction", "una restricción de ISAPI o CGI"),
        [(404, 3)] = ("no MIME type for this extension", "no hay tipo MIME para esta extensión"),
        [(404, 4)] = ("no handler for this extension", "no hay controlador para esta extensión"),
        [(404, 5)] = ("request filtering: a blocked sequence in the URL", "filtrado de peticiones: secuencia bloqueada en la URL"),
        [(404, 6)] = ("request filtering: the method is not allowed", "filtrado de peticiones: método no permitido"),
        [(404, 7)] = ("request filtering: the extension is denied", "filtrado de peticiones: extensión denegada"),
        [(404, 8)] = ("request filtering: a hidden folder", "filtrado de peticiones: carpeta oculta"),
        [(404, 10)] = ("request filtering: a header is too long", "filtrado de peticiones: encabezado demasiado largo"),
        [(404, 11)] = ("request filtering: double escaping", "filtrado de peticiones: doble codificación"),
        [(404, 13)] = ("request filtering: the body is too large", "filtrado de peticiones: cuerpo demasiado grande"),
        [(404, 14)] = ("request filtering: the URL is too long", "filtrado de peticiones: URL demasiado larga"),
        [(404, 15)] = ("request filtering: the query string is too long", "filtrado de peticiones: cadena de consulta demasiado larga"),
        [(405, 0)] = ("the method is not allowed", "método no permitido"),
        [(500, 0)] = ("an error in the application or a module: read the application's own log",
            "un error de la aplicación o de un módulo: lea el log de la aplicación"),
        [(500, 13)] = ("the web server is too busy", "el servidor web está saturado"),
        [(500, 19)] = ("invalid configuration: web.config or applicationHost.config", "configuración no válida: web.config o applicationHost.config"),
        [(500, 21)] = ("a module is not recognized", "un módulo no se reconoce"),
        [(500, 22)] = ("httpModules does not apply in integrated mode", "httpModules no se aplica en modo integrado"),
        [(500, 23)] = ("httpHandlers does not apply in integrated mode", "httpHandlers no se aplica en modo integrado"),
        [(500, 24)] = ("impersonation does not apply in integrated mode", "la suplantación no se aplica en modo integrado"),
        [(500, 30)] = ("the ASP.NET Core app did not start inside IIS", "la aplicación ASP.NET Core no arrancó dentro de IIS"),
        [(500, 31)] = ("the .NET runtime the app needs is not installed", "falta instalar el runtime de .NET que necesita la aplicación"),
        [(500, 32)] = ("the app was published for another processor architecture", "la aplicación se publicó para otra arquitectura de procesador"),
        [(500, 33)] = ("the app does not reference Microsoft.AspNetCore.App", "la aplicación no hace referencia a Microsoft.AspNetCore.App"),
        [(500, 34)] = ("in-process and out-of-process apps share one application pool", "aplicaciones in-process y out-of-process comparten un grupo de aplicaciones"),
        [(500, 35)] = ("more than one in-process app in one application pool", "más de una aplicación in-process en un grupo de aplicaciones"),
        [(500, 36)] = ("the ASP.NET Core Hosting Bundle is missing or damaged", "falta el Hosting Bundle de ASP.NET Core o está dañado"),
        [(500, 37)] = ("the ASP.NET Core app did not start within its time limit", "la aplicación ASP.NET Core no arrancó dentro de su límite de tiempo"),
        [(500, 38)] = ("the app's DLL was not found", "no se encontró la DLL de la aplicación"),
        [(502, 1)] = ("the CGI program took too long", "el programa CGI tardó demasiado"),
        [(502, 2)] = ("the CGI program ended early", "el programa CGI terminó antes de tiempo"),
        [(502, 3)] = ("the server behind IIS did not answer properly", "el servidor detrás de IIS no respondió bien"),
        [(502, 4)] = ("no server behind IIS is available", "no hay ningún servidor disponible detrás de IIS"),
        [(502, 5)] = ("the ASP.NET Core process did not start", "el proceso de ASP.NET Core no arrancó"),
        [(503, 0)] = ("the application pool is unavailable", "el grupo de aplicaciones no está disponible"),
        [(503, 2)] = ("the limit of concurrent requests was reached", "se alcanzó el límite de peticiones simultáneas"),
        [(503, 3)] = ("the ASP.NET queue is full", "la cola de ASP.NET está llena"),
        [(503, 4)] = ("the FastCGI queue is full: PHP cannot keep up", "la cola de FastCGI está llena: PHP no da abasto")
    };

    /// <summary>The code as IIS writes it: <c>500.30</c>, or <c>500</c> when the log has no substatus.</summary>
    public static string Code(int status, int? subStatus) => subStatus is { } sub ? FormattableString.Invariant($"{status}.{sub}")
        : status.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>What the code means, or <see langword="null"/> when Microsoft's lists do not say.</summary>
    public static string? Meaning(int status, int? subStatus, bool spanish = false) =>
        subStatus is { } sub && Meanings.TryGetValue((status, sub), out var text) ? spanish ? text.Spanish : text.English : null;
}
