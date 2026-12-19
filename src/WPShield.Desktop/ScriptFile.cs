using System.IO;
using System.Text;

namespace WPShield.Desktop;

/// <summary>
/// Writes a script the operator asked the desktop to save, as the CLI's output redirected to a file would be. Writing is all
/// it does: WPShield never runs what it saves (ADR 0014, section 4). UTF-8 with a byte order mark, so Windows PowerShell 5.1
/// reads it as UTF-8 even if a later edit adds a character outside ASCII.
/// </summary>
internal static class ScriptFile
{
    internal static void Save(string path, string text) =>
        File.WriteAllText(path, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
}
