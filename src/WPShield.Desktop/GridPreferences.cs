using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;

namespace WPShield.Desktop;

internal sealed record GridColumnPreference(double Width, DataGridLengthUnitType Unit, bool Hidden);
internal sealed record GridSortPreference(string Path, ListSortDirection Direction);
/// <param name="Collapsed">For a panel that can be hidden. Files saved before this existed read as shown.</param>
internal sealed record GridLayout(Dictionary<string, GridColumnPreference> Columns, Dictionary<string, GridSortPreference[]> Sorts,
    bool Collapsed = false);

internal sealed class GridPreferences(string path)
{
    private const int MaxBytes = 128 * 1024;
    private static readonly object FileGate = new();

    internal static GridPreferences? ForDesktop() => Application.Current is App &&
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) is { Length: > 0 } directory
        ? new(Path.Combine(directory, "WPShield", "desktop-grids.json")) : null;

    internal GridLayout? Read(string key)
    {
        lock (FileGate) return ReadAll().GetValueOrDefault(key);
    }

    internal void Save(string key, GridLayout layout)
    {
        lock (FileGate)
        {
            string? temporary = null;
            try
            {
                var layouts = ReadAll();
                layouts[key] = layout;
                var bytes = JsonSerializer.SerializeToUtf8Bytes(layouts);
                if (bytes.Length > MaxBytes) return;
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    stream.Write(bytes);
                File.Move(temporary, path, overwrite: true);
                temporary = null;
            }
            catch (Exception ex) when (Unavailable(ex)) { }
            finally
            {
                if (temporary is not null)
                {
                    try { File.Delete(temporary); }
                    catch (Exception ex) when (Unavailable(ex)) { }
                }
            }
        }
    }

    private Dictionary<string, GridLayout> ReadAll()
    {
        try
        {
            using var stream = File.OpenRead(path);
            if (stream.Length is 0 or > MaxBytes) return [];
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            return JsonSerializer.Deserialize<Dictionary<string, GridLayout>>(bytes) ?? [];
        }
        catch (Exception ex) when (Unavailable(ex)) { return []; }
    }

    private static bool Unavailable(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or System.Security.SecurityException
            or ArgumentException or NotSupportedException or JsonException;
}
