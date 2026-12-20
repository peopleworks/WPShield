namespace WPShield.Cli.Enable;

/// <summary>
/// One change to one site, and how to undo it.
/// </summary>
/// <remarks>
/// Every change carries its own reversal rather than relying on a single restore at the end. A
/// failure at step three has to undo steps one and two, and a restore that only knows how to put a
/// whole file back cannot help when the change was a binding.
/// </remarks>
internal sealed record SiteChange(string Description, Action Apply, Action Revert);

/// <summary>What <c>enable</c> found, and what it would do about it.</summary>
internal sealed record EnablePlan
{
    public required string SiteName { get; init; }
    public required string PublicHost { get; init; }

    /// <summary>Every name the site answers to from outside. The gateway has to know them all: it refuses the one it does not.</summary>
    public required IReadOnlyList<string> PublicHosts { get; init; }

    /// <summary>The scheme the site is verified over: https when it has such a binding.</summary>
    public required string Scheme { get; init; }

    /// <summary>The site also answers to any name, through a binding without one.</summary>
    public bool HasUnnamedBinding { get; init; }

    public string Url => Urls[0];

    /// <summary>Every public address of the site, the one it is verified by first: each name, over each scheme it answers to.</summary>
    public required IReadOnlyList<string> Urls { get; init; }
    public required int DestinationPort { get; init; }
    public bool NeedsLoopbackBinding { get; init; }

    /// <summary>The site has a WPShield rule already, as after <c>disable</c>: it is replaced, and a failure leaves it off.</summary>
    public bool RuleExists { get; init; }
    public IReadOnlyList<string> RuleOrderedBefore { get; init; } = [];
}

/// <summary>The result of asking the site whether it still works.</summary>
/// <param name="Healthy">
/// False for a 5xx, and false for a redirect chain that does not terminate inside the hop limit —
/// which is the shape <c>ERR_TOO_MANY_REDIRECTS</c> takes when <c>wp-config.php</c> is not
/// translating the header.
/// </param>
/// <param name="Detail">
/// The status line and nothing else. No body, no headers beyond it, following the same rule as
/// everything else in this project that writes evidence.
/// </param>
internal sealed record SiteHealth(bool Healthy, string Detail);
