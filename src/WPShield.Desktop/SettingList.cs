using System.Globalization;

namespace WPShield.Desktop;

/// <summary>The headings of the settings list, by what a setting is about rather than by its key.</summary>
internal static class SettingGroups
{
    /// <summary>The longest prefix wins: <c>proposals.web_*</c> belongs to the web, the rest of <c>proposals.*</c> to the logon proposals.</summary>
    private static readonly (string Prefix, string Name, string Nombre)[] Known = new[]
    {
        ("analyst.", "AI analyst", "Analista de IA"),
        ("mcp.", "Detail given to AI tools", "Detalle que reciben las herramientas de IA"),
        ("defense.", "Decision engine (logons)", "Motor de decisiones (inicios de sesión)"),
        ("proposals.", "Firewall proposals (logons)", "Propuestas para el firewall (inicios de sesión)"),
        ("firewall.", "Firewall proposals (logons)", "Propuestas para el firewall (inicios de sesión)"),
        ("proposals.web_", "Web: sites and block list", "Web: sitios y lista de bloqueo"),
        ("http.", "Web: sites and block list", "Web: sitios y lista de bloqueo"),
        ("attacks.", "Views and labels", "Vistas y etiquetas"),
        ("labels.", "Views and labels", "Vistas y etiquetas"),
        ("retention.", "Evidence store", "Almacén de evidencia"),
    }.OrderByDescending(g => g.Item1.Length).ToArray();

    internal static bool IsKnown(string key) => Known.Any(g => key.StartsWith(g.Prefix, StringComparison.Ordinal));

    /// <summary>A setting a later catalog adds under a new prefix is still listed, under "Other".</summary>
    internal static string Name(string key, bool spanish)
    {
        var group = Known.FirstOrDefault(g => key.StartsWith(g.Prefix, StringComparison.Ordinal));
        return group.Prefix is null ? spanish ? "Otros" : "Other" : spanish ? group.Nombre : group.Name;
    }
}

/// <summary>The order of the settings list and what its search box matches, as somebody reading the screen expects.</summary>
internal sealed class SettingList(bool spanish)
{
    private const CompareOptions Loose = CompareOptions.IgnoreCase | CompareOptions.IgnoreNonSpace;

    private readonly CompareInfo compare = CultureInfo.GetCultureInfo(spanish ? "es-ES" : "en-US").CompareInfo;

    /// <summary>Groups by their heading, with "Other" last, and settings by the title shown inside each one.</summary>
    internal SettingRow[] Order(IEnumerable<SettingRow> rows)
    {
        var titles = Comparer<string>.Create((a, b) => compare.Compare(a, b, Loose));
        return [.. rows.OrderBy(r => !SettingGroups.IsKnown(r.Key)).ThenBy(r => r.Group, titles).ThenBy(r => r.Name, titles)
            .ThenBy(r => r.Key, StringComparer.Ordinal)];
    }

    /// <summary>Every word must appear somewhere in what the row and its detail show, ignoring case and accents.</summary>
    internal bool Matches(SettingRow row, string query) => Words(query).All(word =>
        new[] { row.Name, row.Key, row.Description, row.Group, row.Summary }.Any(text => compare.IndexOf(text, word, Loose) >= 0));

    internal static string[] Words(string query) =>
        DisplayText.Clean(query, 100).Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
