namespace WPShield.Cli.Analyst;

/// <summary>Reads a secret from the console without echoing it: a star per character, Backspace edits, Enter ends.</summary>
internal static class ConsoleSecret
{
    private const int MaxChars = 4096;

    /// <summary>The typed text, or <see langword="null"/> when nothing was typed. Redirected input is read as one line.</summary>
    public static string? Read(string prompt)
    {
        Console.Error.Write(prompt);
        if (Console.IsInputRedirected) return Console.In.ReadLine();
        var typed = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Escape)
            {
                typed.Clear();
                break;
            }
            if (key.Key == ConsoleKey.Backspace)
            {
                if (typed.Length == 0) continue;
                typed.Length--;
                Console.Error.Write("\b \b");
                continue;
            }
            if (key.KeyChar == '\0' || typed.Length >= MaxChars) continue;
            typed.Append(key.KeyChar);
            Console.Error.Write('*');
        }
        Console.Error.WriteLine();
        var text = typed.ToString();
        typed.Clear();
        return text.Length == 0 ? null : text;
    }
}
