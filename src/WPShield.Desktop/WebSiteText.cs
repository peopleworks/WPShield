using System.Globalization;
using WPShield.Cli.Install;
using WPShield.Evidence;

namespace WPShield.Desktop;

/// <summary>Why an IIS site's log is not read, what to do about it, and the notice that says so without being asked.</summary>
internal static class WebSiteText
{
    /// <summary>The sites the notice names one by one; the Web page lists them all.</summary>
    internal const int Named = 5;

    /// <param name="Text">What the operator has to know: how many sites, which, why, and what to do.</param>
    /// <param name="Command">The lines that grant the read access, to copy; <see langword="null"/> when no folder refuses it.</param>
    internal sealed record Notice(string Text, string? Command);

    /// <summary>
    /// The notice, or <see langword="null"/> when nothing is wrong. Not knowing is a notice of its own and never a zero. A service
    /// that is not recording is not: the command center already says it, in red, and the last known states would be a guess.
    /// </summary>
    internal static Notice? For(WebSiteWatch watch, bool spanish)
    {
        string L(string en, string es) => spanish ? es : en;
        if (watch.Unknown is WebSiteWatch.NotRecording) return null;
        // A computer without IIS reads the same as one whose configuration is closed: with no site ever known, there is nothing to watch.
        if (!watch.Known)
            return watch.Sites.Count == 0 ? null : new(L($"Nobody can tell which IIS sites are being read: {Reason(watch.Unknown, spanish)}. Attacks on them may not be recorded. The deployment guide has the read access the service needs.",
                $"No se puede saber qué sitios de IIS se están leyendo: {Reason(watch.Unknown, spanish)}. Los ataques contra ellos pueden quedar sin registrar. La guía de despliegue tiene los permisos de lectura que necesita el servicio."), null);
        var unread = watch.NeedYou;
        if (unread.Count == 0) return null;

        var lines = new List<string>
        {
            L($"{unread.Count:N0} of {watch.Total:N0} IIS sites {(unread.Count == 1 ? "is" : "are")} not being read. Attacks on {(unread.Count == 1 ? "it" : "them")} are not recorded.",
                $"{unread.Count:N0} de {watch.Total:N0} sitios de IIS sin leer. Los ataques contra {(unread.Count == 1 ? "ese sitio" : "esos sitios")} no quedan registrados.")
        };
        lines.AddRange(unread.Take(Named).Select(site => $"  {Name(site.Site)} · {Reason(site.Site.Reason, spanish)} · {Remedy(site.Site, spanish)}"));
        if (unread.Count > Named)
            lines.Add(L($"  and {unread.Count - Named:N0} more, in Attacks > Web.", $"  y {unread.Count - Named:N0} más, en Ataques > Web."));
        lines.Add(L("If one is left unread on purpose, add its name to http.unwatched_sites in Settings.",
            "Si alguno se deja sin leer a propósito, añada su nombre a http.unwatched_sites en Ajustes."));
        var grant = watch.NeedGrant;
        return new(string.Join(Environment.NewLine, lines), grant.Count == 0 ? null : string.Join(Environment.NewLine, IisReadGrants.ForSites(grant)));
    }

    internal static string Name(WebSiteCoverage site)
    {
        var name = DisplayText.Clean(site.Name, 100);
        return name.Length > 0 ? name : site.SiteId.ToString(CultureInfo.InvariantCulture);
    }

    private static string Remedy(WebSiteCoverage site, bool spanish)
    {
        string L(string en, string es) => spanish ? es : en;
        return site.Reason switch
        {
            "access-denied" => L("copy the command and run it as administrator", "copie el comando y ejecútelo como administrador"),
            "logging-disabled" => L("enable its logging in IIS Manager", "active su registro en el Administrador de IIS"),
            "log-format-not-w3c" => L("set its log format to W3C in IIS Manager", "ponga su formato de registro en W3C en el Administrador de IIS"),
            "no-log-directory" => L("set its log directory in IIS Manager", "defina su carpeta de registro en el Administrador de IIS"),
            "no-log-folder" => L("it was read before: check where IIS writes its log now", "antes se leía: revise dónde escribe IIS su log ahora"),
            _ => L("see Attacks > Web", "vea Ataques > Web")
        };
    }

    internal static string Reason(string? reason, bool spanish)
    {
        string L(string en, string es) => spanish ? es : en;
        return reason switch
        {
            null => L("no interval recorded", "sin intervalo registrado"),
            "access-denied" => L("access denied", "acceso denegado"),
            "central-logging-mode" => L("IIS uses central logging", "IIS usa registro centralizado"),
            "iis-configuration-unreadable" => L("IIS configuration could not be read", "no se pudo leer la configuración de IIS"),
            "no-http-binding" => L("no HTTP or HTTPS binding", "sin binding HTTP ni HTTPS"),
            "logging-disabled" => L("logging disabled", "registro deshabilitado"),
            "log-format-not-w3c" => L("the log format is not W3C", "el formato del log no es W3C"),
            "no-log-directory" => L("no log directory configured", "sin carpeta de logs configurada"),
            "no-log-folder" => L("log folder is missing", "falta la carpeta de logs"),
            "no-log-file" => L("log file is missing", "falta el archivo de log"),
            "no-fields-directive" => L("missing W3C field list", "falta la lista de campos W3C"),
            "not-read-yet" => L("the log has not been read yet", "el log aún no se ha leído"),
            "not-in-configuration" => L("site is absent from the current IIS configuration", "el sitio no figura en la configuración actual de IIS"),
            "catch-up-bound" => L("catch-up limit reached", "se alcanzó el límite de lectura histórica"),
            "file-restarted" => L("the log file was restarted", "se reinició el archivo de log"),
            _ => DisplayText.Clean(reason, 100)
        };
    }
}
