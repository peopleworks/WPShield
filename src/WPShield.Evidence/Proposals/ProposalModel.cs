using System.Text.Json.Nodes;

namespace WPShield.Evidence.Proposals;

/// <summary>
/// Where a target stands (ADR 0014, section 2). Stable and untranslated: the JSON output and every reader match on
/// them.
/// </summary>
public static class ProposalStates
{
    /// <summary>At least one would-block decision about it within the lookback; under observation.</summary>
    public const string Candidate = "candidate";

    /// <summary>Observed long enough and still active: WPShield proposes a block the operator makes.</summary>
    public const string Proposed = "proposed";

    /// <summary>Was a candidate, and has had no decision for the still-active window.</summary>
    public const string Quiet = "quiet";

    /// <summary>A rule the operator made already covers it.</summary>
    public const string Blocked = "blocked";

    /// <summary>Proposing it could lock the operator out, or a fact needed to check could not be read.</summary>
    public const string Refused = "refused";

    /// <summary>The order every surface lists them in.</summary>
    public static readonly IReadOnlyList<string> Order = [Proposed, Candidate, Quiet, Blocked, Refused];
}

/// <summary>The settings of ADR 0014, section 9, as one read.</summary>
/// <param name="ReturnDays">
/// Distinct UTC days with attempts that make a decided target a returner, proposed whether or not it is active now
/// (ADR 0014, amendment 1).
/// </param>
public sealed record ProposalOptions(int LookbackDays, int ObserveDays, int StillActiveHours, int NetworkRollup, int MaxCommands,
    int ReviewDays, int ReturnDays = 2)
{
    public static ProposalOptions Default { get; } = new(7, 7, 48, 2, 50, 90, 2);
}

/// <summary>One target - an address, or a /24 or /64 - and where it stands.</summary>
/// <param name="Target">Canonical text: an address, or a network as the engine names one (<c>203.0.113.0/24</c>).</param>
/// <param name="Reason">Why it is refused or blocked, or what it was rolled up from. Never attacker text.</param>
/// <param name="FirstDecision">The start of its observation: its first would-block decision still stored.</param>
/// <param name="DecisionDays">Distinct UTC days with a would-block decision about it.</param>
/// <param name="Rules">The engine rules that decided about it, from the fixed vocabulary only.</param>
/// <param name="Attempts">Failed logons from it within the lookback, over whole hours.</param>
/// <param name="Share">Its share of all failed logons within the lookback.</param>
/// <param name="Members">For a network proposed in place of its addresses: those addresses.</param>
/// <param name="AttackDays">
/// Distinct UTC days with failed logons from it within the lookback, from the stored hourly aggregates - which reach back
/// further than the engine's decisions do (ADR 0014, amendment 1).
/// </param>
public sealed record ProposalTarget(string Target, bool Network, string State, string? Reason, DateTimeOffset FirstDecision,
    DateTimeOffset LastDecision, int DecisionDays, long Decisions, IReadOnlyList<string> Rules, long Attempts, double Share,
    IReadOnlyList<string> Members, int AttackDays = 0);

/// <summary>Everything one evaluation found, with the coverage its "quiet" depends on.</summary>
/// <param name="Attempts">All failed logons within the lookback, with or without an address.</param>
/// <param name="Truncated">A bound stopped a scan: the list may miss targets, and says so.</param>
public sealed record ProposalSet(DateTimeOffset Now, DateTimeOffset From, ProposalOptions Options, long Attempts,
    IReadOnlyList<ProposalTarget> Targets, IReadOnlyList<EvidenceCoverage> Coverage, bool Truncated)
{
    public IEnumerable<ProposalTarget> InState(string state) => Targets.Where(target => target.State == state);
}

/// <summary>The catalog entries of ADR 0014, section 9. Every one takes effect at the next evaluation.</summary>
public static class ProposalSettings
{
    public const string LookbackDays = "proposals.lookback_days";
    public const string ObserveDays = "proposals.observe_days";
    public const string StillActiveHours = "proposals.still_active_hours";
    public const string NetworkRollup = "proposals.network_rollup";
    public const string MaxCommands = "proposals.max_commands";
    public const string ReviewDays = "proposals.review_days";
    public const string ReturnDays = "proposals.return_days";
    public const string WebDays = "proposals.web_days";
    public const string WebMinRequests = "proposals.web_min_requests";
    public const string WebAuto = "proposals.web_auto";

    internal static IEnumerable<SettingDefinition> Definitions() =>
    [
        Int(LookbackDays, "Days of engine decisions a proposal looks at.", "Días de decisiones que consulta una propuesta.", 7, 1, 30, SettingUnit.Days),
        Int(ObserveDays, "Days a target is observed, from its first decision, before it is proposed. 0 proposes at the first decision.",
            "Días de observación desde la primera decisión antes de proponer un destino. Con 0 se propone en la primera decisión.", 7, 0, 30, SettingUnit.Days),
        Int(StillActiveHours, "Hours within which a target must have had a decision to be proposed; older is 'quiet'.",
            "Horas desde la última decisión para considerar activo un destino; pasado ese plazo se considera inactivo.", 48, 1, 336, SettingUnit.Hours),
        Int(NetworkRollup, "Proposed addresses of one /24 or /64 that make WPShield propose the network instead.",
            "Direcciones propuestas de una misma /24 o /64 a partir de las que se propone la red.", 2, 2, 64),
        Int(MaxCommands, "Most commands or list entries printed in one run, ranked by share of attempts.",
            "Máximo de comandos o entradas que se imprimen por ejecución, ordenados por proporción de intentos.", 50, 1, 200),
        Int(ReviewDays, "Days from today to the review date written into every generated rule.",
            "Días desde hoy hasta la fecha de revisión indicada en cada regla generada.", 90, 7, 365, SettingUnit.Days),
        Int(ReturnDays, "Days with attempts within the lookback that make a decided target a returner, proposed whether active or not.",
            "Días con intentos dentro del periodo para proponer un destino reincidente, esté activo o no.", 2, 2, 30, SettingUnit.Days),
        Int(WebDays, "Days of web requests the web block list looks at; an address with none in them leaves the list.",
            "Días de peticiones web que consulta la lista de bloqueo web; una dirección sin ninguna en ese plazo sale de la lista.", 7, 1, 30, SettingUnit.Days),
        Int(WebMinRequests, "Distinct requests no visitor makes, by site and path, that put an address on the web block list.",
            "Peticiones distintas que ningún visitante hace, por sitio y ruta, para que una dirección entre en la lista de bloqueo web.", 2, 2, 50),
        // ADR 0016, stage 1. The confirmation lists the sites and says what to check first, so only it may say true.
        SettingDefinitions.Boolean(WebAuto,
            "Whether the desktop applies the web block list by itself every 15 minutes, while it is open as administrator, and in a scheduled task the operator created. It is turned on in Attacks, Web block list, Apply now; here it can only be turned off.",
            "Si el escritorio aplica solo la lista de bloqueo web cada 15 minutos, mientras está abierto como administrador, y en una tarea programada que creó el operador. Se enciende en Ataques, Bloqueo web, Aplicar ahora; aquí solo se puede apagar.",
            SettingEffect.NextUse,
            new("it is turned on in the desktop, in Attacks, Web block list, Apply now, which shows the sites and what to check first. Here it can only be turned off",
                "se enciende en el escritorio, en Ataques, Bloqueo web, Aplicar ahora, que muestra los sitios y qué comprobar antes. Aquí solo se puede apagar")),
    ];

    /// <summary>
    /// The current values. A stored value the catalog would refuse - which the operator tool cannot write - falls back
    /// to that key's default, as the engine's settings do.
    /// </summary>
    public static ProposalOptions Read(EvidenceSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var values = settings.List().ToDictionary(v => v.Key, v => v.Value, StringComparer.Ordinal);
        int Value(string key)
        {
            var definition = SettingCatalog.All[key];
            var value = values.TryGetValue(key, out var stored) && definition.Validate(stored) is null ? stored : definition.Default;
            return value.GetValue<int>();
        }
        return new(Value(LookbackDays), Value(ObserveDays), Value(StillActiveHours), Value(NetworkRollup), Value(MaxCommands),
            Value(ReviewDays), Value(ReturnDays));
    }

    /// <summary>The web block list's settings (amendment 8), with the same fallback as <see cref="Read"/>.</summary>
    public static WebBlockOptions ReadWeb(EvidenceSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var values = settings.List().ToDictionary(v => v.Key, v => v.Value, StringComparer.Ordinal);
        int Value(string key)
        {
            var definition = SettingCatalog.All[key];
            var value = values.TryGetValue(key, out var stored) && definition.Validate(stored) is null ? stored : definition.Default;
            return value.GetValue<int>();
        }
        return new(Value(WebDays), Value(WebMinRequests), Value(ReviewDays));
    }

    /// <summary>Whether the operator turned the automatic refresh of the web rule on (ADR 0016). Off unless the store says true.</summary>
    public static bool ReadWebAuto(EvidenceSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return settings.Get(WebAuto) is JsonValue value && value.TryGetValue<bool>(out var on) && on;
    }

    private static SettingDefinition Int(string key, string description, string es, int value, int min, int max, SettingUnit unit = SettingUnit.None) =>
        SettingDefinitions.Number(key, description, es, value, min, max, unit, invariantEnglish: true);
}
