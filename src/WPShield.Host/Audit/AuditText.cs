using System.Text;

namespace WPShield.Cli.Audit;

internal static class AuditText
{
    /// <summary>One line of audit text with control characters removed from terminal output.</summary>
    internal static string Printable(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        var builder = new StringBuilder(text.Length);

        foreach (var character in text.ReplaceLineEndings(" "))
        {
            builder.Append(char.IsControl(character) ? '?' : character);
        }

        return builder.ToString().Trim();
    }
}
