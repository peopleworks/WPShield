using System.Buffers;
using WPShield.Abstractions;

namespace WPShield.Rules.Windows;

/// <summary>
/// <c>IIS-PATH-003</c> - program code in the path of an ASP.NET cookieless request.
/// </summary>
/// <remarks>
/// <para>
/// ASP.NET can keep a session or a ticket in the path instead of a cookie, as a segment such as <c>(S(...))</c>. The attack
/// on CVE-2026-142748 uses such a segment to reach the compiler of ASP.NET on .NET Framework, with source code in the rest of
/// the path. <c>IIS-PATH-001</c> sees part of it and scores 60, because an odd path shape alone can be a sloppy client; this
/// shape cannot.
/// </para>
/// <para>
/// <b>Three things together, in one path.</b> A cookieless segment; a double quote, plain or typographic, which is what
/// closes the string the code is written into; and proof that what surrounds it is code: a line break or another control
/// character, or words of Visual Basic source. Each one alone has an innocent caller - an old ASP.NET site, a link copied with its quotes, a page about
/// programming - and none of them fires. No marker a tool leaves in its request is matched: a tool changes it in a second.
/// </para>
/// <para>
/// <b>It does not patch anything.</b> A request shaped another way can reach the same flaw, and only Microsoft's updates
/// close it.
/// </para>
/// <para>
/// <b>Score 100.</b> No browser, no crawler and no application asks for source code after a quote in a cookieless path.
/// </para>
/// </remarks>
public sealed class CookielessCodeRequestRule : IRequestPathRule
{
    internal const int Score = 100;

    /// <summary>The quotes Visual Basic reads as one: plain, the two typographic ones and the full-width one.</summary>
    private static readonly SearchValues<char> Quotes = SearchValues.Create("\"\u201C\u201D\uFF02");

    /// <summary>Line breaks that are not control characters, so normalization keeps them.</summary>
    private static readonly SearchValues<char> LineBreaks = SearchValues.Create("\u2028\u2029");

    /// <summary>Source code, in the lowercase of a normalized path.</summary>
    private static readonly SearchValues<string> Code = SearchValues.Create(
        ["#if ", "#end if", "#externalsource", "end sub", "end function", "end class", "shared sub", "public sub", "httpcontext.", "system.web.",
            "system.diagnostics.", "system.reflection.", "createobject("],
        StringComparison.Ordinal);

    public string Id => "IIS-PATH-003";

    public ValueTask<RuleFinding?> EvaluateAsync(
        InspectionContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        var path = context.NormalizedPath;
        var match = path.FirstAcrossViews(view =>
            HasCode(view.Value, path.HadControlCharacter)
                ? PathSegments.Any(view, segment => IsCookieless(segment) ? "cookieless" : null)
                : null);

        return ValueTask.FromResult(match is null
            ? null
            : PathSegments.Finding(Id, Score, "Findings.CookielessCodeRequest", match, "form"));
    }

    private static bool HasCode(string path, bool hadControlCharacter)
    {
        var quote = path.AsSpan().IndexOfAny(Quotes);
        return quote >= 0 && (hadControlCharacter || path.AsSpan().ContainsAny(LineBreaks) || path.AsSpan(quote).ContainsAny(Code));
    }

    /// <summary>A segment that opens as ASP.NET writes one: a parenthesis, one letter, a parenthesis.</summary>
    private static bool IsCookieless(string segment) =>
        segment.Length > 3 && segment[0] == '(' && char.IsAsciiLetter(segment[1]) && segment[2] == '(';
}
