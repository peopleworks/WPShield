using System.Text.Json;
using System.Text.Json.Nodes;

namespace WPShield.Analyst;

internal static class ProviderHttpError
{
    /// <summary>
    /// What a provider said when it refused, in whichever common shape it used: Anthropic's <c>error.message</c>, a
    /// bare <c>error</c> string, <c>message</c> or <c>mensaje</c>, <c>detail</c> or <c>detalle</c>, or <c>title</c>.
    /// A body in none of them (an HTML page from a proxy, plain text) is shown as a bounded, cleaned excerpt, because
    /// "no error message" leaves the operator nothing to act on. Always scrubbed of the key.
    /// </summary>
    public static string Excerpt(string body, string? mediaType, string? key)
    {
        string Clean(string? text, int max) => SecretScrubber.Scrub(text, key, max);
        if (string.IsNullOrWhiteSpace(body)) return "an empty answer";
        try
        {
            if (JsonNode.Parse(body) is JsonObject json)
            {
                var error = json["error"];
                var message = Text(error is JsonObject inner ? inner["message"] : null) ?? Text(error) ?? Text(json["message"]) ??
                    Text(json["mensaje"]) ?? Text(json["detail"]) ?? Text(json["detalle"]) ?? Text(json["title"]);
                if (!string.IsNullOrWhiteSpace(message)) return Clean(message, 300);
            }
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException or FormatException)
        {
        }
        var excerpt = Clean(mediaType is "text/html" ? WithoutTags(body) : body, 200);
        return excerpt.Length == 0
            ? "an answer with no readable text"
            : $"its answer{(mediaType is null ? "" : $" ({Clean(mediaType, 60)})")} begins: {excerpt}";
    }

    private static string? Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    /// <summary>
    /// The text of an HTML error page, with tags dropped, <c>style</c> and <c>script</c> contents skipped (IIS's own
    /// 500.30 page opens with its stylesheet) and whitespace collapsed. No parser, no regex.
    /// </summary>
    private static string WithoutTags(string html)
    {
        var text = new System.Text.StringBuilder(Math.Min(html.Length, 4096));
        var space = false;
        var i = 0;
        while (i < html.Length)
        {
            var c = html[i];
            if (c == '<')
            {
                var skipTo = SkippedElementEnd(html, i);
                var close = html.IndexOf('>', skipTo);
                i = close < 0 ? html.Length : close + 1;
                space = true;
                continue;
            }
            i++;
            if (char.IsWhiteSpace(c)) { space = true; continue; }
            if (space && text.Length > 0) text.Append(' ');
            space = false;
            text.Append(c);
        }
        return text.ToString();
    }

    /// <summary>Where the closing tag of a <c>style</c> or <c>script</c> element opened at <paramref name="at"/> starts; otherwise <paramref name="at"/>.</summary>
    private static int SkippedElementEnd(string html, int at)
    {
        foreach (var name in new[] { "style", "script" })
        {
            if (string.Compare(html, at + 1, name, 0, name.Length, StringComparison.OrdinalIgnoreCase) != 0) continue;
            var end = html.IndexOf("</" + name, at, StringComparison.OrdinalIgnoreCase);
            return end < 0 ? html.Length : end;
        }
        return at;
    }
    internal static async Task<string> ReadBoundedAsync(HttpContent content, int max, CancellationToken cancellationToken, bool rejectOverflow = false)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        var limit = rejectOverflow ? max + 1 : max;
        var buffer = new byte[limit];
        var total = 0;
        int read;
        while (total < limit && (read = await stream.ReadAsync(buffer.AsMemory(total, limit - total), cancellationToken)) > 0) total += read;
        if (rejectOverflow && total > max)
            throw new AnalystProviderException("Ollama's response exceeded the response size limit.");
        return System.Text.Encoding.UTF8.GetString(buffer, 0, total);
    }
}
