using System.Text;

namespace WPShield.WebEvidence;

/// <summary>
/// The shape of a route, without the identifiers in it: <c>/orders/8123/lines</c> becomes <c>/orders/{n}/lines</c>
/// (ADR 0011, amendment 3).
/// </summary>
/// <remarks>
/// <para>
/// <b>A segment is kept only when it reads like a word of a route.</b> The failing requests of ordinary visitors are kept
/// here, and a path can carry an order number, an e-mail address or a password-reset token. A list of things to remove is
/// always one shape short, which is why ADR 0011 never reads the query string; so this says what may stay and replaces
/// everything else.
/// </para>
/// <para>
/// <b>What it cannot tell.</b> A name in a path (<c>/author/maria</c>), or a code of letters that can be pronounced
/// (<c>/invite/akubezoqi</c>), is a word like any other, and stays. That is why routes are kept for two weeks, only on the server, and leave it only with <c>mcp.detailed_records</c>.
/// </para>
/// </remarks>
public static class RoutePattern
{
    public const int MaxSegments = 8;
    public const int MaxWordLength = 20;
    private const int MaxSegmentLength = 48;
    private const string Number = "{n}";
    private const string Identifier = "{id}";
    private const string More = "/{more}";

    /// <summary>The route of a normalized path, as it may be kept.</summary>
    /// <param name="segments">Normalized segments (<see cref="Abstractions.RequestPathView.Segments"/>), never a raw path.</param>
    public static string Of(IReadOnlyList<string> segments)
    {
        ArgumentNullException.ThrowIfNull(segments);
        if (segments.Count == 0) return "/";
        var route = new StringBuilder();
        foreach (var segment in segments.Take(MaxSegments)) route.Append('/').Append(Segment(segment));
        if (segments.Count > MaxSegments) route.Append(More);
        return route.ToString();
    }

    private static string Segment(string segment)
    {
        if (segment.Length > 0 && segment.All(char.IsAsciiDigit)) return Number;
        // One short versioned name is part of a route (v2, bootstrap-v5). Two are how a coupon or a license is grouped (ab12-cd34).
        if (segment.Length <= MaxSegmentLength && segment.Split('-', '_', '.', ' ') is var words && words.All(IsWord) &&
            words.Count(word => word.Any(char.IsAsciiDigit)) <= 1) return segment;
        // The extension says which handler answered, and is kept when it is a short word. The name before it is not.
        var dot = segment.LastIndexOf('.');
        return dot >= 0 && segment.Length - dot is > 1 and <= 6 && segment.AsSpan(dot + 1).IndexOfAnyExceptInRange('a', 'z') < 0
            ? Identifier + segment[dot..] : Identifier;
    }

    /// <summary>
    /// Letters only and pronounceable, or a very short name with a version such as <c>v2</c> or <c>php8</c>. The empty piece is
    /// the one before the dot of <c>.env</c>.
    /// </summary>
    private static bool IsWord(string word)
    {
        if (word.Length > MaxWordLength) return false;
        var letters = word.TakeWhile(char.IsLetter).Count();
        if (letters == word.Length) return !HasConsonantRun(word);
        return letters is > 0 and <= 3 && word.Length - letters <= 2 && word.AsSpan(letters).IndexOfAnyExceptInRange('0', '9') < 0;
    }

    /// <summary>Six consonants in a row: a random token without digits, not a name somebody chose.</summary>
    private static bool HasConsonantRun(string word)
    {
        var run = 0;
        foreach (var letter in word)
        {
            run = char.IsAscii(letter) && !"aeiouy".Contains(letter) ? run + 1 : 0;
            if (run == 6) return true;
        }
        return false;
    }
}
