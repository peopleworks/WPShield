using System.Globalization;
using System.Windows;
using System.Windows.Media;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Decisions;

namespace WPShield.Desktop;

internal enum CommandSection { Protection, Attacks, Web, Health, Posture, Exposure, Analyst, Outbound }
internal enum CommandTone { Neutral, Grey, Green, Red }

internal sealed record CommandMetric(string Label, string Value, CommandTone Tone = CommandTone.Neutral,
    string? Tooltip = null, Geometry? Trend = null)
{
    public string Help => Tooltip ?? Value;
}

internal sealed record CommandTile(CommandSection Section, string Title, string Status, CommandTone Tone,
    IReadOnlyList<CommandMetric> Metrics, IReadOnlyList<CommandMetric>? Details = null, double? Progress = null);

/// <summary>Presentation of recorded evidence. Coverage determines whether zero and a green indicator are earned.</summary>
internal sealed class CommandCenterTiles(bool spanish)
{
    private string L(string en, string es) => spanish ? es : en;
    private string Unknown => L("Unknown", "Desconocido");
    private string NoData => L("No data", "Sin datos");
    private string StartCollector => L("Start the WPShield service with evidence collection enabled.",
        "Inicie el servicio WPShield con la recolección de evidencia activada.");
    private string Firewall => L(ExposureVerdicts.Source, "según las reglas del Firewall de Windows");

    /// <param name="automatic">The automatic refresh of the web block list in one line, or <see langword="null"/> without a reading.</param>
    internal IReadOnlyList<CommandTile> Build(CommandCenterRead? read, WebRuleText.Automatic? automatic = null) =>
        [Protection(read), Attacks(read), Web(read, automatic), Health(read), Posture(read), Exposure(read), Analyst(read), Outbound()];

    private CommandTile Protection(CommandCenterRead? read)
    {
        var title = "WPShield";
        var section = CommandSection.Protection;
        if (read is null) return new(section, title, NoData, CommandTone.Grey, []);
        var collector = read.Collector;
        var line = ProtectionStatus.CollectorLine(collector, spanish);
        var tone = collector.State switch
        {
            CollectorState.Recording when collector.Problems.Count == 0 => CommandTone.Green,
            CollectorState.Stopped when collector.LastRecorded is not null => CommandTone.Red,
            _ => CommandTone.Grey
        };
        var rdpProblem = collector.Problems.FirstOrDefault(p => p.StartsWith(AttemptPairing.RdpChannel + ":", StringComparison.Ordinal));
        var securityProblem = collector.Problems.FirstOrDefault(p => p.StartsWith(AttemptPairing.SecurityChannel + ":", StringComparison.Ordinal));
        var facts = read.Facts.OrderByDescending(f => f.TakenAt).FirstOrDefault();
        var freshFacts = IsFresh(facts, read.At);
        return new(section, title, line.Title, tone,
        [
            Sensor(L("Security", "Seguridad"), securityProblem, collector),
            Sensor("RDP", rdpProblem, collector),
            new("IIS", Sites(read.Web), read.Web.Complete ? CommandTone.Green : CommandTone.Grey),
            new(L("Host facts", "Datos del host"), facts is null ? L("No snapshot yet", "Aún sin instantánea") : Status(facts, read.At),
                freshFacts ? CommandTone.Green : CommandTone.Grey),
            new(L("Newest evidence", "Evidencia más reciente"), read.NewestRecord is { } at ? Age(read.At - at) : NoData,
                Tooltip: read.NewestRecord is { } time ? Time(time) : NoData),
            .. Mail(read)
        ]);
    }

    /// <summary>A mail that stops looks like a quiet day in the mailbox, so this tile says whether it is leaving.</summary>
    private IReadOnlyList<CommandMetric> Mail(CommandCenterRead read)
    {
        if (read.Mail is not { } reading) return [];
        var text = new MailSignalText(spanish);
        var line = text.For(reading);
        return [new(text.Label, line.Value, line.Tone, line.Help)];
    }

    private CommandMetric Sensor(string name, string? problem, CollectorReading collector)
    {
        if (problem is not null)
            return new(name, Unknown, CommandTone.Grey, ProtectionStatus.Describe(problem, spanish));
        var current = collector.State == CollectorState.Recording;
        return new(name, current ? L("Reading", "Leyendo") : NoData, current ? CommandTone.Green : CommandTone.Grey);
    }

    private CommandTile Attacks(CommandCenterRead? read)
    {
        var title = L("Logon attacks", "Ataques a inicios de sesión");
        if (read is null) return new(CommandSection.Attacks, title, NoData, CommandTone.Grey, []);
        var logons = read.Logons;
        var coverage = logons.HourCoverage.State;
        var coveredHours = logons.Week.Where(b => b.Covered).ToArray();
        var baseline = coveredHours.Length == 0 ? NoData : coveredHours.Average(b => b.Attempts).ToString("N1", CultureInfo.CurrentCulture);
        var active = logons.Active;
        var decisions = active.Decisions.Count(d => d.Action == DecisionActions.WouldBlock);
        var accountFact = read.Fact(HostFacts.Inventory, HostFacts.Accounts);
        var accounts = accountFact?.Value<HostAccounts>();
        var fullName = !IsFresh(accountFact, read.At) ? Unknown : accounts?.FullNameTargeted switch
        {
            true when accounts.FullNameMatches is { } n => L($"YES ({n:N0})", $"SÍ ({n:N0})"),
            false => L("No", "No"),
            _ => Unknown
        };
        var exactHour = logons.LastHour.Detailed && (coverage != CoverageReport.None || logons.LastHour.Attempts > 0);
        // The counts add SQL Server logins to Windows logons, so the status names which of them were recorded: an hour
        // whose SQL Server logins went unread must never read as one in which nobody tried them.
        // And reading the log whole says nothing about an instance set not to write to it.
        var sql = logons.SqlHourCoverage?.State ?? CoverageReport.None;
        var auditing = SqlAuditState.From(read.Fact(HostFacts.SqlAudit), read.At);
        var status = coverage != CoverageReport.Full ? L("Last hour · coverage incomplete", "Última hora · cobertura incompleta")
            : sql == CoverageReport.None ? L("Last hour · Windows logons only", "Última hora · solo inicios de Windows")
            : auditing.State == SqlAuditState.NotWritten ? L("Last hour · SQL Server writes no failures", "Última hora · SQL Server no escribe los fallidos")
            : sql == CoverageReport.Full ? auditing.Vouches ? L("Last hour · Windows and SQL Server", "Última hora · Windows y SQL Server")
                : L("Last hour · SQL Server setting not known", "Última hora · ajuste de SQL Server desconocido")
            : L("Last hour · SQL Server coverage incomplete", "Última hora · cobertura de SQL Server incompleta");
        return new(CommandSection.Attacks, title, status,
            coverage == CoverageReport.Full && sql != CoverageReport.Partial && (sql == CoverageReport.None || auditing.Vouches)
                ? CommandTone.Neutral : CommandTone.Grey,
        [
            new(L("Failed attempts", "Intentos fallidos"), exactHour ? Number(logons.LastHour.Attempts) : NoData),
            new(L("7-day hourly average", "Media por hora de 7 días"), baseline, Tooltip:
                L($"{coveredHours.Length} of 168 hours recorded", $"{coveredHours.Length} de 168 horas registradas")),
            new(L("Would block · Monitor", "Bloquearía · Monitor"),
                active.EngineStarted is null ? NoData : (active.Truncated ? "≥ " : "") + Number(decisions)),
            new(L("Most active network", "Red más activa"), logons.TopNetwork is { } network ? DisplayText.Clean(network, 64) : "—",
                Tooltip: L("Grouped from the top recorded source addresses in the last hour.", "Agrupada a partir de los principales orígenes registrados en la última hora.")),
            new(L("Real account full names tried", "Nombres completos de cuentas probados"), fullName,
                fullName == Unknown ? CommandTone.Grey : accounts?.FullNameTargeted == true ? CommandTone.Red : CommandTone.Neutral,
                Tooltip: Status(accountFact, read.At)),
            AfterFailures(read.AfterFailures)
        ]);
    }

    /// <summary>
    /// A Remote Desktop logon from an address that failed many times the day before: somebody may have guessed a password.
    /// Red when there is one, a number of none only when every logon of the 7 days could be checked, and unknown otherwise.
    /// </summary>
    private CommandMetric AfterFailures(LogonsAfterFailures? checks)
    {
        var name = L("Remote Desktop logons after failures · 7 days", "Inicios por Escritorio remoto tras fallos · 7 días");
        var rule = L($"A logon from an address that failed {LogonsAfterFailures.Threshold} or more times in the {LogonsAfterFailures.Window.TotalHours:0} hours before.",
            $"Un inicio desde una dirección que falló {LogonsAfterFailures.Threshold} o más veces en las {LogonsAfterFailures.Window.TotalHours:0} horas anteriores.");
        if (checks is null) return new(name, Unknown, CommandTone.Grey, Tooltip: rule);
        var after = checks.After;
        if (after.Count > 0)
        {
            var newest = after[0];
            return new(name, Number(after.Count), CommandTone.Red, Tooltip: rule + " " + L(
                $"Newest: {Time(newest.Logon.At)}, {DisplayText.Clean(newest.Logon.User, 64)} from {newest.Address}, after {newest.Failures:N0} failures. Was it you? If not, change that account's password and look at what changed since: blocking the address is not enough, it already got in.",
                $"La más reciente: {Time(newest.Logon.At)}, {DisplayText.Clean(newest.Logon.User, 64)} desde {newest.Address}, tras {newest.Failures:N0} fallos. ¿Fue usted? Si no, cambie la contraseña de esa cuenta y revise qué cambió desde entonces: bloquear la dirección no basta, ya entró."));
        }
        if (checks.Complete) return new(name, Number(0), CommandTone.Neutral, Tooltip: rule);
        var unknown = checks.Logons.Count(l => l.Unknown);
        return new(name, Unknown, CommandTone.Grey, Tooltip: rule + " " + (unknown > 0
            ? L($"{unknown:N0} logon(s) could not be checked: failed logons were not recorded for the whole day before them.",
                $"{unknown:N0} inicio(s) no se pudieron comprobar: los inicios fallidos no se registraron durante todo el día anterior.")
            : L("The Remote Desktop logons were not read whole or are not current.", "Los inicios por Escritorio remoto no se leyeron completos o no están al día.")));
    }

    private CommandTile Web(CommandCenterRead? read, WebRuleText.Automatic? automatic)
    {
        var title = "Web";
        if (read is null) return new(CommandSection.Web, title, NoData, CommandTone.Grey,
            [new(WebObservationIds.PhpOutsideEntryPoints, NoData, CommandTone.Grey)]);
        var web = read.Web;
        var observed = web.Summary.Observations;
        var tone = observed > 0 ? CommandTone.Red : web.Complete ? CommandTone.Green : CommandTone.Grey;
        var status = !web.HasData ? NoData : web.Complete ? L("Full coverage", "Cobertura completa") : L("Partial coverage", "Cobertura parcial");
        var from = web.Summary.HoursFrom;
        var rate = web.Complete ? (web.Summary.Requests / (read.At - from).TotalMinutes).ToString("N1", CultureInfo.CurrentCulture) : "—";
        return new(CommandSection.Web, title, status, tone,
        [
            new(L("Requests / minute", "Peticiones / minuto"), rate, Tooltip:
                L($"{web.Summary.Requests:N0} requests recorded since {Time(from)}", $"{web.Summary.Requests:N0} peticiones registradas desde {Time(from)}")),
            new(L("Rule findings", "Hallazgos de reglas"), web.HasData ? Number(web.Summary.Findings) : NoData),
            new("wp-login POST", web.HasData ? Number(web.Summary.LoginPosts) : NoData),
            new("XML-RPC POST", web.HasData ? Number(web.Summary.XmlrpcPosts) : NoData),
            new(WebObservationIds.PhpOutsideEntryPoints, observed > 0 || web.Complete ? Number(observed) : NoData, tone,
                L("2xx PHP responses outside WordPress entry points.", "Respuestas 2xx de PHP fuera de los puntos de entrada de WordPress.")),
            new(L("Sites read", "Sitios leídos"), Sites(web)),
            .. automatic is null ? Array.Empty<CommandMetric>()
                : [new(L("Automatic block", "Bloqueo automático"), automatic.Value, automatic.Tone, automatic.Help)]
        ]);
    }

    private CommandTile Health(CommandCenterRead? read)
    {
        var title = L("Server health", "Salud del servidor");
        var reading = read?.Fact(HostFacts.Health);
        var now = read?.At ?? DateTimeOffset.UtcNow;
        var health = reading?.Value<HostHealth>();
        var status = Status(reading, now);
        var recent = read?.HealthHistory ?? [];
        var volumes = health?.Volumes.OrderByDescending(v => v.HoldsIisLogs == true)
            .ThenBy(v => Ratio(v.FreeBytes, v.TotalBytes) ?? 1).ToArray() ?? [];
        var disk = volumes.FirstOrDefault();
        var restarts = read?.Restarts ?? [];
        var restartCodes = restarts.GroupBy(r => r.BugCheck)
            .OrderByDescending(group => group.Count())
            .Select(group => $"{group.Count():N0} × {group.Key ?? L("code unknown", "código desconocido")}").ToArray();
        var patch = health?.Patch;
        var update = patch?.UpdateLogReadable == true
            ? patch.LastCumulativeUpdate is { } name
                ? DisplayText.Clean(name, HostPatchLevel.MaxTitleLength) + (patch.DaysSinceCumulativeUpdate(now) is { } days
                    ? L($" · {days:N0} d ago", $" · hace {days:N0} d") : "")
                : L("No cumulative update found in the retained log", "El log conservado no registra una actualización acumulativa")
            : Unknown;
        var metrics = new List<CommandMetric>
        {
            new(L("Uptime", "Tiempo activo"), health is null ? Unknown : Age(TimeSpan.FromSeconds(health.UptimeSeconds))),
            new("CPU", Percent(health?.CpuPercent / 100), Trend: HealthPlot(recent, now, h => h.CpuAverage / 100)),
            new(L("Memory used", "Memoria utilizada"), Percent(Used(health?.MemoryAvailableBytes, health?.MemoryTotalBytes)),
                Trend: HealthPlot(recent, now, h => Used(h.MemoryMinAvailable, h.MemoryTotal))),
            new(L("Disk free", "Disco libre"), disk is null ? Unknown : $"{Safe(disk.Name)} · {Percent(Ratio(disk.FreeBytes, disk.TotalBytes))}",
                Trend: disk is null ? null : HealthPlot(recent, now, h => h.VolumeMinFree.TryGetValue(disk.Name, out var bytes) ? Ratio(bytes, disk.TotalBytes) : null)),
            new(L("Unexpected restarts · 30 d", "Reinicios inesperados · 30 d"),
                restartCodes.Length > 0 ? string.Join(" · ", restartCodes) : NoData,
                restartCodes.Length > 0 && IsFresh(reading, now) ? CommandTone.Red : CommandTone.Grey,
                restartCodes.Length > 0 ? string.Join(Environment.NewLine, restartCodes) : L("No restart records. System log coverage is unknown.",
                    "Sin registros de reinicios. Se desconoce la cobertura del registro del sistema.")),
            new(L("Windows build", "Compilación de Windows"), Safe(patch?.Build)),
            new("ntoskrnl.exe", Safe(patch?.KernelVersion)),
            new(L("Last cumulative update", "Última actualización acumulativa"), update)
        };
        var details = new List<CommandMetric>(metrics);
        details.AddRange(volumes.Select(volume => new CommandMetric(L("Free on volume", "Libre en volumen"),
            $"{Safe(volume.Name)} · {Percent(Ratio(volume.FreeBytes, volume.TotalBytes))}")));
        details.AddRange(restarts.Select(restart => new CommandMetric(Time(restart.At), restart.BugCheck ?? Unknown)));
        return new(CommandSection.Health, title, status, IsFresh(reading, now) ? CommandTone.Neutral : CommandTone.Grey, metrics, details);
    }

    private CommandTile Posture(CommandCenterRead? read)
    {
        var title = L("IIS posture", "Postura de IIS");
        var reading = read?.Posture?.Reading;
        var now = read?.At ?? DateTimeOffset.UtcNow;
        var posture = reading?.Value<HostPosture>();
        var verdict = PostureVerdict.Of(reading, now);
        var valid = posture is { Complete: true, PoolsTotal: > 0, PoolsAdministrator: >= 0 } && posture.PoolsAdministrator <= posture.PoolsTotal;
        var progress = valid ? 1 - (double)posture!.PoolsAdministrator!.Value / posture.PoolsTotal!.Value : (double?)null;
        CommandMetric Counted(string label, string value, int? found, string check, string? tooltip = null, Geometry? trend = null)
        {
            // The audit lists what it could not read beside what it found: a zero with failed reads is not a zero.
            var unread = verdict.Findings.FirstOrDefault(f => f.Id == check) is { } f && found is { } known ? Math.Max(0, f.Items - known) : 0;
            var text = unread > 0 ? value + L($" · {unread:N0} not read", $" · {unread:N0} sin leer") : value;
            return new(label, text, verdict.State == PostureStates.Critical && found > 0 ? CommandTone.Red : CommandTone.Neutral, tooltip, trend);
        }
        var count = valid ? L($"{posture!.PoolsAdministrator:N0} of {posture.PoolsTotal:N0}", $"{posture!.PoolsAdministrator:N0} de {posture.PoolsTotal:N0}") : Unknown;
        var points = read?.PostureHistory ?? [];
        var history = points.Select(p => (p.TakenAt,
            p.Complete && p.PoolsTotal > 0 ? Ratio(p.PoolsAdministrator, p.PoolsTotal) : null)).ToArray();
        var metrics = new CommandMetric[]
        {
            Counted(L("Pools as administrator", "Pools como administrador"), count, posture?.PoolsAdministrator, "AUDIT-002",
                L("Progress measures the share of pools without administrator rights. Trend shows the administrator share over 30 days.",
                    "El avance mide la proporción de pools sin derechos de administrador. La tendencia muestra la proporción con esos derechos en 30 días."),
                Plot(history, now.AddDays(-30), now)),
            new(L("Server-wide PHP", "PHP a nivel de servidor"), Flag(posture?.PhpServerLevel)),
            Counted(L("Writable site folders", "Carpetas de sitio escribibles"), Count(posture?.WritableSiteFolders), posture?.WritableSiteFolders, "AUDIT-005"),
            new(L("FTP overlaps", "Solapamientos con FTP"), Count(posture?.FtpOverlaps)),
            new(L("Last reading", "Última lectura"), reading is null ? NoData : Time(reading.TakenAt))
        };
        var details = metrics.Concat(verdict.Findings.Select(f => new CommandMetric($"{f.Id} · {Severity(f.Severity)}", PostureFindings.Text(f, posture, spanish),
                verdict.State == PostureStates.Critical && f.Severity == PostureStates.Critical ? CommandTone.Red : CommandTone.Neutral)))
            .Concat(points.Select(p => new CommandMetric(Time(p.TakenAt),
                p.Complete ? $"{Count(p.PoolsAdministrator)} / {Count(p.PoolsTotal)}" : Unknown))).ToArray();
        var tone = verdict.State switch
        {
            PostureStates.Critical => CommandTone.Red,
            PostureStates.Clear => CommandTone.Green,
            PostureStates.Warning => CommandTone.Neutral,
            _ => CommandTone.Grey
        };
        var later = read?.Posture?.Unfinished is { } unfinished
            ? L($" · the reading at {Time(unfinished.TakenAt)} could not look at everything", $" · la lectura de {Time(unfinished.TakenAt)} no pudo verlo todo") : "";
        return new(CommandSection.Posture, title, Headline(verdict, posture) + Status(reading, now, verdict.Stale) + later, tone, metrics, details, progress);
    }

    /// <summary>The verdict in words, so the card says it without its color. Empty when the reading's own status already says why it is unknown.</summary>
    private string Headline(PostureVerdict verdict, HostPosture? posture)
    {
        // Under an unknown verdict AUDIT-001 only repeats that it could not look; what it did see is the news.
        var actionable = verdict.Actionable.Where(f => verdict.State != PostureStates.Unknown || f.Id != "AUDIT-001").ToArray();
        var worst = actionable.Length == 0 ? "" : PostureFindings.Text(actionable[0], posture, spanish) +
            (actionable.Length > 1 ? L($" · and {actionable.Length - 1} more", $" · y {actionable.Length - 1} más") : "") + " · ";
        return verdict switch
        {
            { State: PostureStates.Critical } => L("Critical · ", "Crítico · ") + worst,
            { State: PostureStates.Warning } => L("To review · ", "Por revisar · ") + worst,
            { State: PostureStates.Clear } => L("No warnings · ", "Sin avisos · "),
            { Reason: PostureVerdict.Incomplete } => Unknown + L(" · the audit could not look at everything · ", " · la auditoría no pudo ver todo · "),
            { Reason: PostureVerdict.ChecksMissing or PostureVerdict.CountsNotClear } =>
                Unknown + L(" · not every check has a result · ", " · no todas las comprobaciones tienen resultado · "),
            _ when worst.Length == 0 => "",
            { Stale: true } => L("Back then: ", "Entonces: ") + worst,
            _ => L("What it could see: ", "Lo que pudo ver: ") + worst
        };
    }

    private string Severity(string severity) => severity switch
    {
        "critical" => L("critical", "crítico"),
        "warn" => L("to review", "por revisar"),
        "info" => L("for information", "informativo"),
        "pass" => L("passed", "correcto"),
        _ => Unknown
    };

    private CommandTile Exposure(CommandCenterRead? read)
    {
        var title = L("Exposure", "Exposición");
        var reading = read?.Fact(HostFacts.Ports);
        var now = read?.At ?? DateTimeOffset.UtcNow;
        var ports = reading?.Value<HostPorts>();
        var fresh = IsFresh(reading, now);
        var canCallRed = reading is { Status: HostFactStatus.Ok or HostFactStatus.Partial } &&
            !IsStale(reading, now) && ports?.FirewallRead == true;
        var listeners = ports?.Listeners.Select(port =>
        {
            var verdict = ports.FirewallRead || port.Verdict == ExposureVerdicts.LocalOnly ? port.Verdict : ExposureVerdicts.Unknown;
            var red = canCallRed && ExposureVerdicts.IsRed(port.Protocol, port.Port, verdict);
            var process = DisplayText.Clean(port.Process, HostFacts.MaxNameLength);
            var label = $"{DisplayText.Clean(port.Protocol, 8)} {port.Port}" + (process.Length > 0 ? $" · {process}" : "");
            var value = Verdict(verdict);
            var address = DisplayText.Clean(port.Address, 64);
            var help = $"{label} · {value} · {Firewall}" + (address.Length > 0 ? $" · {address}" : "");
            if (red) help += " · " + L("Restrict the firewall rule to the addresses that need it.",
                "Restrinja la regla a las direcciones que la necesitan.");
            return new CommandMetric(label, value, red ? CommandTone.Red : !fresh || verdict == ExposureVerdicts.Unknown ? CommandTone.Grey : CommandTone.Neutral, help);
        }).OrderByDescending(row => row.Tone == CommandTone.Red).ToArray() ?? [];
        var tone = listeners.Any(row => row.Tone == CommandTone.Red) ? CommandTone.Red : fresh && ports?.FirewallRead == true ? CommandTone.Neutral : CommandTone.Grey;
        var status = Status(reading, now) + " · " + Firewall;
        var total = new CommandMetric(L("Listening endpoints", "Endpoints en escucha"), ports is null ? Unknown : Number(listeners.Length));
        return new(CommandSection.Exposure, title, status, tone, [total, .. listeners.Take(5)], [total, .. listeners]);
    }

    private string Verdict(string verdict) => verdict switch
    {
        ExposureVerdicts.OpenToAny => L("Open to any address", "Abierto a cualquier dirección"),
        ExposureVerdicts.Restricted => L("Restricted", "Restringido"),
        ExposureVerdicts.Blocked => L("Blocked", "Bloqueado"),
        ExposureVerdicts.LocalOnly => L("Local only", "Solo local"),
        _ => Unknown
    };

    private CommandTile Analyst(CommandCenterRead? read)
    {
        var status = read is null ? NoData : !read.AnalystConfigured ? L("Not configured", "Sin configurar")
            : L("Configured · open analyst for usage and reports", "Configurado · abre el analista para ver el uso y los informes");
        var metrics = read is not { AnalystConfigured: true } ? Array.Empty<CommandMetric>()
            : [new(L("Last daily review", "Última revisión diaria"), Daily(read), Tooltip: L(
                "The whole server over the last 24 hours, the most critical first. Nothing is sent until you press Send.",
                "Todo el servidor en las últimas 24 horas, lo más crítico primero. No se envía nada hasta que pulses Enviar."))];
        return new(CommandSection.Analyst, L("AI analyst", "Analista de IA"), status, CommandTone.Grey, metrics);
    }

    private string Daily(CommandCenterRead read) => read.Daily switch
    {
        { Read: false } => Unknown,
        { At: null } => L("None yet", "Ninguna todavía"),
        { At: { } at } daily => Time(at) + (daily.Complete ? "" : L(" · partial", " · parcial"))
    };

    private CommandTile Outbound() => new(CommandSection.Outbound,
        L("Outbound from web processes", "Conexiones salientes de procesos web"),
        L("Not measured yet", "Aún sin medición"), CommandTone.Grey,
        [new(L("Sensor", "Sensor"), L("Deferred to its own ADR", "Pendiente de su propio ADR"))]);

    private string Status(HostFactReading? reading, DateTimeOffset now, bool? stale = null)
    {
        if (reading is null) return L("No snapshot yet", "Aún sin instantánea") + " · " + StartCollector;
        var status = reading.Status switch
        {
            HostFactStatus.Ok => "",
            HostFactStatus.Partial => L("Partial · ", "Parcial · "),
            _ => Unknown + " · "
        };
        if (stale ?? IsStale(reading, now))
            status += L("STALE · ", "CADUCADA · ") + Age(now - reading.TakenAt) + " · ";
        status += Time(reading.TakenAt);
        if (reading.Status != HostFactStatus.Ok)
            status += $" · {DisplayText.Clean(reading.Reason, 256)} · {DisplayText.Clean(reading.Remedy, 500)}";
        return status;
    }

    private static bool IsFresh(HostFactReading? reading, DateTimeOffset now) =>
        reading is { Status: HostFactStatus.Ok } && !IsStale(reading, now);

    private static bool IsStale(HostFactReading reading, DateTimeOffset now) => now - reading.TakenAt > HostFacts.Cadence(reading.Fact);

    private string Sites(CommandWeb web) => web.Watch switch
    {
        { Sites.Count: 0 } => NoData,
        { Known: false } => Unknown,
        var watch => $"{watch.Read:N0} / {watch.Total:N0}"
    };
    private string Flag(bool? value) => value is null ? Unknown : value.Value ? L("Yes", "Sí") : L("No", "No");
    private string Count(int? value) => value is { } n ? Number(n) : Unknown;
    private string Safe(string? value) => string.IsNullOrWhiteSpace(value) ? Unknown : DisplayText.Clean(value, HostFacts.MaxNameLength);
    private string Percent(double? value) => value is double n ? n.ToString("P0", CultureInfo.CurrentCulture) : Unknown;
    private static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
    private static string Number(long value) => value.ToString("N0", CultureInfo.CurrentCulture);

    private static string Age(TimeSpan span)
    {
        span = span < TimeSpan.Zero ? TimeSpan.Zero : span;
        return span.TotalDays >= 1 ? $"{(int)span.TotalDays} d {span.Hours} h"
            : span.TotalHours >= 1 ? $"{(int)span.TotalHours} h {span.Minutes} min"
            : span.TotalMinutes >= 1 ? $"{span.Minutes} min" : $"{span.Seconds} s";
    }

    private static double? Ratio(long? value, long? total) =>
        value is >= 0 && total is > 0 ? Math.Clamp((double)value.Value / total.Value, 0, 1) : null;
    private static double? Used(long? free, long? total) => 1 - Ratio(free, total);

    private static Geometry? HealthPlot(IReadOnlyList<HealthHour> rows, DateTimeOffset now, Func<HealthHour, double?> value)
    {
        var hour = TimeSpan.FromHours(1);
        var end = new DateTimeOffset(now.UtcTicks - now.UtcTicks % hour.Ticks, TimeSpan.Zero);
        var start = end.AddHours(-23);
        var lookup = rows.ToDictionary(h => h.Hour);
        return Plot(Enumerable.Range(0, 24).Select(i =>
        {
            var at = start.AddHours(i);
            return (at, lookup.TryGetValue(at, out var sample) ? value(sample) : null);
        }), start, end);
    }

    // Fixed coordinates keep the shares comparable. Missing hours break the line.
    private static Geometry? Plot(IEnumerable<(DateTimeOffset At, double? Value)> values, DateTimeOffset start, DateTimeOffset end)
    {
        var geometry = new StreamGeometry();
        var hasData = false;
        using (var path = geometry.Open())
        {
            var joining = false;
            foreach (var (at, value) in values)
            {
                if (value is not double share || !double.IsFinite(share))
                {
                    joining = false;
                    continue;
                }
                var x = 1 + 98 * Math.Clamp((at - start).TotalSeconds / (end - start).TotalSeconds, 0, 1);
                var y = 1 + 16 * (1 - Math.Clamp(share, 0, 1));
                var point = new Point(x, y);
                if (!joining)
                {
                    path.BeginFigure(new Point(x - 0.5, y), false, false);
                    joining = true;
                }
                path.LineTo(point, true, false);
                hasData = true;
            }
        }
        geometry.Freeze();
        return hasData ? geometry : null;
    }
}
