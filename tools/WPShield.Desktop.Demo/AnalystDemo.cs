using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using WPShield.Analyst;
using WPShield.Cli;
using WPShield.Cli.Analyst;
using WPShield.Evidence;

namespace WPShield.Desktop.Demo;

/// <summary>
/// The analyst view for the screenshots. A scripted provider calls two real read-only tools against the synthetic store,
/// then answers in the closed format of ADR 0010, amendment 3, with counts computed from the same synthetic failures.
/// Nothing is sent anywhere, and the key is an obvious placeholder held in memory.
/// </summary>
internal static class AnalystDemo
{
    private const string Key = "demo-key-not-real-0123456789";
    private static readonly DateTimeOffset From = DemoData.Now.AddDays(-3);

    internal static string Question(bool spanish) => spanish
        ? "¿Qué dirección IP me ha atacado más en los últimos 3 días?"
        : "Which IP address attacked me the most in the last 3 days?";

    internal static AnalystService Service(string store, bool spanish, TimeProvider clock)
    {
        Reset(store);
        using (var evidence = EvidenceStore.OpenForWriting(store))
        {
            var settings = new EvidenceSettings(evidence);
            settings.Set(AnalystSettings.Provider, "\"relay\"", "demo-operator", "Demo provider", DemoData.Now);
            settings.Set(AnalystSettings.RelayUrl, "\"https://relay.example\"", "demo-operator", "Demo Relay", DemoData.Now);
            settings.Set(AnalystSettings.Language, spanish ? "\"es\"" : "\"en\"", "demo-operator", "Demo language", DemoData.Now);
            settings.Set(AnalystSettings.Enabled, "true", "demo-operator", "Demo analyst", DemoData.Now);
        }

        var range = new JsonObject { ["from"] = Stamp(From), ["to"] = Stamp(DemoData.Now) };
        var answer = Answer(spanish);
        var host = new AnalystHost(store, () => true, _ => null, _ => false, clock, (_, _) => SimulatedProvider.Scripted(
            SimulatedProvider.Turn("tool_use", "",
                SimulatedProvider.Call("demo-1", "coverage", range.DeepClone().AsObject()),
                SimulatedProvider.Call("demo-2", "top_sources", new JsonObject { ["from"] = Stamp(From), ["to"] = Stamp(DemoData.Now), ["limit"] = 5 })),
            SimulatedProvider.Turn("end_turn", answer)))
        { Keys = new DemoKeys() };
        return new AnalystService(host, store);
    }

    /// <summary>Each language starts from an empty report store, so the English conversation never shows in Spanish.</summary>
    private static void Reset(string store)
    {
        SqliteConnection.ClearAllPools();
        var reports = AnalystReportStore.PathBeside(store);
        foreach (var path in new[] { reports, reports + "-wal", reports + "-shm" })
            if (File.Exists(path)) File.Delete(path);
    }

    private static string Stamp(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static string Answer(bool spanish)
    {
        var sources = DemoData.TopFailedLogonSources(From, DemoData.Now, 5);
        var total = sources.Total;
        var top = sources.Rows[0];
        var culture = CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US");
        string N(int value) => value.ToString("N0", culture);
        string Share(int value) => (100.0 * value / total).ToString("0.0", culture) + " %";
        var gapFrom = DemoData.Now.AddHours(-24).UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        var gapTo = DemoData.Now.AddHours(-23).UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture);
        var text = new StringBuilder();

        if (spanish)
        {
            text.AppendLine("## Respuesta corta");
            text.AppendLine($"**{top.Address}** es la dirección con más inicios de sesión fallidos registrados en los últimos 3 días: **{N(top.Count)}** de {N(total)}. La cobertura tiene un hueco de una hora, así que el orden entre cifras cercanas podría cambiar.");
            text.AppendLine();
            text.AppendLine("## Hallazgos");
            text.AppendLine("| Origen | Intentos fallidos | Parte del total | Cuentas probadas |");
            text.AppendLine("| --- | ---: | ---: | ---: |");
            foreach (var row in sources.Rows) text.AppendLine($"| {row.Address} | {N(row.Count)} | {Share(row.Count)} | {N(row.Accounts)} |");
            text.AppendLine();
            text.AppendLine($"- **HOST-AUTH-001** registró una decisión de bloqueo para {DemoData.FirstDecisionAddress} en modo Monitor, así que no se bloqueó nada.");
            text.AppendLine("- La red **192.0.2.0/24** (*Demo edge network*) recibió una decisión de red: varias direcciones vecinas fallaron a la vez.");
            text.AppendLine("- 203.0.113.27 es el *socio de publicación de la demo*: coincide con la lista de permitidos, y sus fallos se registraron sin ninguna acción.");
            text.AppendLine();
            text.AppendLine("## Qué revisar");
            text.AppendLine($"1. Busca en el registro de seguridad un inicio de sesión correcto (`4624`) desde {top.Address} después de su último fallo.");
            text.AppendLine("2. Revisa las decisiones de Monitor con `wpshield decisions`.");
            text.AppendLine("3. Mantén 203.0.113.27 en `defense.allow` solo mientras el socio lo necesite, y revisa esa entrada cada mes.");
            text.AppendLine();
            text.AppendLine("## Cobertura");
            text.AppendLine("Los inicios de sesión fallidos se registraron todo el periodo menos una hora:");
            text.Append($"- {gapFrom} a {gapTo} UTC: no se registró nada, así que los ataques de esa hora no se cuentan.");
        }
        else
        {
            text.AppendLine("## Short answer");
            text.AppendLine($"**{top.Address}** made the most recorded failed logons in the last 3 days: **{N(top.Count)}** of {N(total)}. Coverage has a one-hour gap, so the order of close counts could change.");
            text.AppendLine();
            text.AppendLine("## Findings");
            text.AppendLine("| Source | Failed logons | Share | Accounts tried |");
            text.AppendLine("| --- | ---: | ---: | ---: |");
            foreach (var row in sources.Rows) text.AppendLine($"| {row.Address} | {N(row.Count)} | {Share(row.Count)} | {N(row.Accounts)} |");
            text.AppendLine();
            text.AppendLine($"- **HOST-AUTH-001** recorded a would-block for {DemoData.FirstDecisionAddress} in Monitor mode, so nothing was blocked.");
            text.AppendLine("- The network **192.0.2.0/24** (*Demo edge network*) had a network-wide decision: several neighbours failed together.");
            text.AppendLine("- 203.0.113.27 is the *demo publishing partner*: it matches the allow-list, and its failures were recorded but never acted on.");
            text.AppendLine();
            text.AppendLine("## What to check");
            text.AppendLine($"1. Look in the Security log for a successful logon (`4624`) from {top.Address} after its last failure.");
            text.AppendLine("2. Review the Monitor decisions with `wpshield decisions`.");
            text.AppendLine("3. Keep 203.0.113.27 in `defense.allow` only while the partner still needs it, and review that entry every month.");
            text.AppendLine();
            text.AppendLine("## Coverage");
            text.AppendLine("Failed logons were recorded for the whole period except one hour:");
            text.Append($"- {gapFrom} to {gapTo} UTC: nothing was recorded, so attacks in that hour are not counted.");
        }
        return text.ToString().Replace("\r\n", "\n", StringComparison.Ordinal);
    }

    private sealed class DemoKeys : IAnalystKeyStore
    {
        public string? Read(string provider) => provider == "relay" ? Key : null;

        public DateTimeOffset? SavedAt(string provider) => provider == "relay" ? DemoData.Now.AddDays(-1) : null;

        public void Save(string provider, string key) => throw new NotSupportedException("The demo holds no keys.");

        public bool Remove(string provider) => false;
    }
}
