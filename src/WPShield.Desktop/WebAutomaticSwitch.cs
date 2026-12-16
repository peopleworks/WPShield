using Microsoft.Data.Sqlite;
using WPShield.Cli;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;

namespace WPShield.Desktop;

/// <summary>Whether the operator turned the automatic refresh on, and the sites whose logs the list is built from.</summary>
internal sealed record WebAutomaticReading(bool On, IReadOnlyList<WebSiteCoverage> Sites);

/// <summary>
/// The switch of the automatic refresh (ADR 0016, stage 1): <c>proposals.web_auto</c>, an audited setting. Only the
/// confirmation turns it on, after it listed the sites and said what to check first; turning it off is possible from here,
/// from the Settings window and from <c>wpshield settings</c>.
/// </summary>
internal sealed class WebAutomaticSwitch(string path, Func<bool> elevated, Func<string> user)
{
    internal static WebAutomaticSwitch ForThisHost() => new(EvidenceStore.DefaultPath, EvidenceAccess.IsElevated, EvidenceAccess.CurrentUser);

    /// <summary>Reads the switch only, which is what every refresh asks first.</summary>
    /// <exception cref="EvidenceAccessException">The store could not be read, so whether it is on is unknown.</exception>
    internal bool IsOn()
    {
        try
        {
            using var store = EvidenceAccess.OpenReadOnly(path, elevated());
            return ProposalSettings.ReadWebAuto(new EvidenceSettings(store));
        }
        catch (SqliteException exception)
        {
            throw Unreadable(exception);
        }
    }

    /// <inheritdoc cref="IsOn"/>
    internal WebAutomaticReading Read()
    {
        try
        {
            using var store = EvidenceAccess.OpenReadOnly(path, elevated());
            var web = new WebEvidenceQueries(store);
            var proxied = web.ProxiedNow().ToHashSet();
            return new(ProposalSettings.ReadWebAuto(new EvidenceSettings(store)),
                [.. web.Sites().Select(site => site with { Proxied = site.Proxied || proxied.Contains(site.SiteId) })]);
        }
        catch (SqliteException exception)
        {
            throw Unreadable(exception);
        }
    }

    /// <summary>Stores the switch, recorded with who changed it. Only a person's click in the confirmation reaches this.</summary>
    internal void Turn(bool on)
    {
        if (!elevated()) throw new InvalidOperationException("Changing a setting needs administrator rights.");
        using var store = EvidenceAccess.OpenForSettings(path, elevated: true);
        new EvidenceSettings(store).Set(ProposalSettings.WebAuto, on ? "true" : "false", user(),
            on ? "Turned on in the web block list's confirmation" : "Turned off in the web block list's confirmation", confirmed: true);
    }

    private static EvidenceAccessException Unreadable(SqliteException exception) => new(EvidenceProblem.Unreadable,
        "The settings could not be read: SQLite error " + exception.SqliteErrorCode.ToString(System.Globalization.CultureInfo.InvariantCulture));
}
