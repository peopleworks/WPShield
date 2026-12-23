using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace WPShield.Evidence;

/// <summary>What the latest <c>iis_posture</c> reading says, in one word every surface shares.</summary>
public static class PostureStates
{
    public const string Critical = "critical";
    public const string Warning = "warning";

    /// <summary>A current, complete reading in which every check ran and none found anything to fix.</summary>
    public const string Clear = "clear";

    public const string Unknown = "unknown";
}

/// <summary>
/// Which posture reading to answer from. The service's account is not an administrator, so its own reading often cannot look at
/// everything; six hours after a complete one it would otherwise replace what an administrator's run found.
/// </summary>
/// <param name="Reading">The newest reading that could look at everything, or the newest of all when none ever could.</param>
/// <param name="Unfinished">A later reading that could not look at everything, when there is one.</param>
public sealed record PostureReadings(HostFactReading? Reading, HostFactReading? Unfinished);

/// <summary>
/// The verdict on an <c>iis_posture</c> reading (ADR 0013, amendment 4). The quality of the reading is asked first and the
/// worst finding second, so an old or partial reading is never good news and a critical finding is never hidden by the
/// progress of another check.
/// </summary>
/// <param name="State">One of <see cref="PostureStates"/>.</param>
/// <param name="Reason">Why it is <see cref="PostureStates.Unknown"/>, as a code; <see langword="null"/> otherwise.</param>
/// <param name="Findings">What the reading found, worst first. When the reading does not count today, what it found then.</param>
/// <param name="Stale">Whether the reading is older than three times its cadence.</param>
public sealed record PostureVerdict(string State, string? Reason, IReadOnlyList<HostPostureFinding> Findings, bool Stale)
{
    public const string NoSnapshot = "no-snapshot";
    public const string StaleReading = "stale";
    public const string Incomplete = "incomplete";
    public const string ChecksMissing = "checks-missing";
    public const string CountsNotClear = "counts-not-clear";

    private static readonly string[] Checks =
        ["AUDIT-001", "AUDIT-002", "AUDIT-003", "AUDIT-004", "AUDIT-005", "AUDIT-006", "AUDIT-007", "AUDIT-008", "AUDIT-009", "AUDIT-010",
         "AUDIT-011"];

    public static PostureVerdict Of(HostFactReading? reading, DateTimeOffset now)
    {
        if (reading?.Fact is not (null or HostFacts.Posture)) throw new ArgumentException("Only an iis_posture reading has this verdict.", nameof(reading));
        if (reading is null) return new(PostureStates.Unknown, NoSnapshot, [], false);
        var stale = HostFacts.IsStale(HostFacts.Posture, reading.TakenAt, now);
        var posture = reading.Value<HostPosture>();
        var findings = PostureFindings.Nameless(posture?.Findings).OrderByDescending(f => PostureFindings.Rank(f.Severity))
            .ThenBy(f => f.Id, StringComparer.Ordinal).ToArray();
        PostureVerdict Say(string state, string? reason = null) => new(state, reason, findings, stale);

        if (reading.Status != HostFactStatus.Ok) return Say(PostureStates.Unknown, reading.Status);
        if (stale) return Say(PostureStates.Unknown, StaleReading);
        if (posture is not { Complete: true }) return Say(PostureStates.Unknown, Incomplete);
        var worst = findings.Length == 0 ? 0 : PostureFindings.Rank(findings[0].Severity);
        if (worst == PostureFindings.CriticalRank) return Say(PostureStates.Critical);
        // An absent check is not a passed one: an empty list would otherwise be the cleanest server of all.
        if (Checks.Any(id => findings.All(f => f.Id != id))) return Say(PostureStates.Unknown, ChecksMissing);
        if (worst == PostureFindings.WarningRank) return Say(PostureStates.Warning);
        return posture is { PoolsTotal: > 0, PoolsAdministrator: 0, WritableSiteFolders: 0, FtpOverlaps: 0, PhpServerLevel: not null }
            ? Say(PostureStates.Clear) : Say(PostureStates.Unknown, CountsNotClear);
    }

    /// <summary>The findings an operator has something to do about, worst first.</summary>
    public IEnumerable<HostPostureFinding> Actionable => Findings.Where(f => PostureFindings.Rank(f.Severity) >= PostureFindings.WarningRank);

    /// <summary>The checks a complete audit reports. A test compares them with the ones the audit runs.</summary>
    public static IReadOnlyList<string> RequiredChecks => Checks;
}

/// <summary>
/// The audit's findings as a posture snapshot may hold them: the check's ID, its severity and a count. The audit itself
/// names sites in some IDs and titles; those are for the person at the console and never reach a snapshot or a reader.
/// </summary>
public static class PostureFindings
{
    internal const int CriticalRank = 3;
    internal const int WarningRank = 2;
    private const int IdLength = 9;

    /// <summary>A severity outside the known ones ranks as a warning: it is not known to be fine.</summary>
    internal static int Rank(string severity) => severity switch { "critical" => CriticalRank, "pass" => 0, "info" => 1, _ => WarningRank };

    /// <summary>
    /// One finding per check, from what an audit just found or an earlier build stored. A check that reports one finding per
    /// site (<c>AUDIT-006.&lt;site&gt;</c>) becomes the number of sites at its worst severity.
    /// </summary>
    public static IReadOnlyList<HostPostureFinding> Nameless(IEnumerable<HostPostureFinding>? findings) =>
        [.. (findings ?? []).Where(f => IsCheck(f.Id)).GroupBy(f => f.Id[..IdLength], StringComparer.Ordinal).Select(check =>
        {
            var severity = check.Select(f => Severity(f.Severity)).MaxBy(Rank)!;
            var worst = check.Where(f => Severity(f.Severity) == severity).ToArray();
            return new HostPostureFinding(check.Key, severity, worst.Any(f => f.Id.Length > IdLength) ? worst.Length : worst.Max(f => f.Items));
        }).OrderBy(f => f.Id, StringComparer.Ordinal)];

    /// <summary>The same, on a stored row: rows written before this rule carry names and stay for 400 days.</summary>
    internal static void Clean(JsonObject payload)
    {
        if (payload["findings"] is not JsonArray stored) return;
        payload["findings"] = JsonSerializer.SerializeToNode(Nameless(stored.Deserialize<HostPostureFinding[]>(HostFacts.Json)), HostFacts.Json);
    }

    /// <summary>What a finding means, with its count. Written here, never taken from the store.</summary>
    /// <param name="posture">The reading it came from; its own counters are used where an item list also holds failed reads.</param>
    public static string Text(HostPostureFinding finding, HostPosture? posture, bool spanish)
    {
        ArgumentNullException.ThrowIfNull(finding);
        string L(string english, string es) => spanish ? es : english;
        string N(int value) => value.ToString(CultureInfo.InvariantCulture);
        var n = N(finding.Items);
        return (finding.Id, finding.Severity) switch
        {
            ("AUDIT-001", "critical") => L("The audit could not look at everything", "La auditoría no pudo verlo todo"),
            ("AUDIT-001", _) => L("IIS was read", "IIS se pudo leer"),
            ("AUDIT-002", "critical") => L($"Pools with administrator rights: {N(posture?.PoolsAdministrator ?? finding.Items)}",
                $"Pools con derechos de administrador: {N(posture?.PoolsAdministrator ?? finding.Items)}"),
            ("AUDIT-002", "pass") => L("No pool has administrator rights", "Ningún pool tiene derechos de administrador"),
            ("AUDIT-002", _) => L($"Pools whose account could not be checked: {n}", $"Pools cuya cuenta no se pudo comprobar: {n}"),
            ("AUDIT-003", "pass") => L("No pool shares a built-in account", "Ningún pool comparte una cuenta integrada"),
            ("AUDIT-003", _) => L($"Pools that share a built-in account: {n}", $"Pools que comparten una cuenta integrada: {n}"),
            ("AUDIT-004", "pass") => L("PHP runs only where WordPress does", "PHP solo se ejecuta donde hay WordPress"),
            ("AUDIT-004", "info") => L("PHP is mapped for the whole server", "PHP está asignado para todo el servidor"),
            ("AUDIT-004", _) => L("PHP runs on sites without WordPress, or could not be checked", "PHP se ejecuta en sitios sin WordPress o no se pudo comprobar"),
            ("AUDIT-005", "critical") => L($"Site folders any account can write to: {N(posture?.WritableSiteFolders ?? finding.Items)}",
                $"Carpetas de sitios que cualquier cuenta puede modificar: {N(posture?.WritableSiteFolders ?? finding.Items)}"),
            ("AUDIT-005", "pass") => L("No site folder is writable by every account", "Ninguna carpeta de sitio puede modificarla cualquier cuenta"),
            ("AUDIT-005", _) => L($"Site folders whose permissions could not be read: {n}", $"Carpetas de sitios cuyos permisos no se pudieron leer: {n}"),
            ("AUDIT-006", "critical") => L($"Sites that answer any host name and contain other sites: {n}",
                $"Sitios que responden a cualquier nombre y contienen otros sitios: {n}"),
            ("AUDIT-006", "pass") => L("No site that answers any host name contains another", "Ningún sitio que responda a cualquier nombre contiene otro"),
            ("AUDIT-006", _) => L($"Stopped sites that answer any host name and contain others: {n}",
                $"Sitios detenidos que responden a cualquier nombre y contienen otros: {n}"),
            ("AUDIT-007", "pass" or "info") => L("No web folder overlaps an FTP folder", "Ninguna carpeta web se solapa con una de FTP"),
            ("AUDIT-007", _) => L("FTP and web folders overlap, or could not all be checked", "Carpetas de FTP y web se solapan o no se pudieron comprobar todas"),
            ("AUDIT-008", "critical") => L("Windows keeps sign-in passwords in clear text in memory (WDigest)",
                "Windows guarda en memoria, en claro, las contraseñas de quien inicia sesión (WDigest)"),
            ("AUDIT-008", "pass" or "info") => L("Passwords are kept and sent only in their strong forms",
                "Las contraseñas se guardan y se envían solo en su forma fuerte"),
            ("AUDIT-008", _) => L($"Password settings that are weak or could not be read: {n}",
                $"Ajustes de contraseñas débiles o que no se pudieron leer: {n}"),
            ("AUDIT-009", "pass" or "info") => L("The server accepts no old protocol (SMB 1, SSL 3.0, TLS 1.0, TLS 1.1)",
                "El servidor no acepta ningún protocolo antiguo (SMB 1, SSL 3.0, TLS 1.0, TLS 1.1)"),
            ("AUDIT-009", _) => L($"Old protocols the server accepts, or that could not be checked: {n}",
                $"Protocolos antiguos que el servidor acepta o que no se pudieron comprobar: {n}"),
            ("AUDIT-010", "pass") => L("LSA protection is set to start with Windows", "La protección de LSA está configurada para arrancar con Windows"),
            ("AUDIT-010", "info") => L("LSA protection is not set to start with Windows", "La protección de LSA no está configurada para arrancar con Windows"),
            ("AUDIT-010", _) => L("Whether LSA protection is set could not be read", "No se pudo leer si la protección de LSA está configurada"),
            ("AUDIT-011", "pass") => L("Every web site has an application pool of its own", "Cada sitio web tiene su propio pool de aplicaciones"),
            ("AUDIT-011", _) => L($"Application pools that serve more than one site: {n}", $"Pools de aplicaciones que sirven a más de un sitio: {n}"),
            _ => L("A check this version does not know", "Una comprobación que esta versión no conoce")
        };
    }

    private static bool IsCheck(string? id) => id is { Length: >= IdLength } && id.StartsWith("AUDIT-", StringComparison.Ordinal) &&
                                               id.AsSpan(6, 3).IndexOfAnyExceptInRange('0', '9') < 0;

    private static string Severity(string? severity) => severity is "critical" or "warn" or "info" or "pass" ? severity : "unknown";
}
