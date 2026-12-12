namespace WPShield.Cli.Web;

/// <summary>Whether this account may read the folder IIS keeps its configuration in, asked before IIS is.</summary>
/// <remarks>
/// IIS watches that folder while it reads the files in it. An account that may read the files and not the folder is not
/// refused: the read does not come back (over 100 seconds on Windows Server 2022 and 2025). The collector reads the site
/// list on the loop that records the logons, so two grants without the third would stop all of it, with no error anywhere.
/// </remarks>
internal static class IisConfigurationFolder
{
    /// <summary>The reason an unreadable configuration carries when the folder is what is missing.</summary>
    internal const string NotListable = WebEvidence.IisLogConfiguration.FolderNotReadable;

    internal static string Path { get; } =
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "inetsrv", "config");

    /// <summary>
    /// <see langword="true"/> when the folder exists and this account may not list it. A folder that is not there is not
    /// this problem: IIS is not installed, and the reader says so itself.
    /// </summary>
    internal static bool IsRefused(string? folder = null)
    {
        try
        {
            using var entries = Directory.EnumerateFileSystemEntries(folder ?? Path).GetEnumerator();
            entries.MoveNext();
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }
}
