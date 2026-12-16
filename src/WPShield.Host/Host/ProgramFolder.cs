using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using WPShield.Cli.Audit;

namespace WPShield.Cli.Host;

/// <summary>One access entry of a file or folder, as Windows keeps it.</summary>
/// <param name="Sid">Who it is for.</param>
/// <param name="Rights">The access mask, generic bits included.</param>
/// <param name="InheritOnly">It applies only to what is created inside, not to this item.</param>
internal sealed record FolderEntry(string Sid, int Rights, bool Allow, bool InheritOnly = false);

/// <summary>The security of one file or folder.</summary>
/// <param name="Link">It is a link to another place, which the check does not follow.</param>
internal sealed record ItemSecurity(string Owner, IReadOnlyList<FolderEntry> Entries, bool Link = false);

/// <summary>Whether a scheduled task may run the program in a folder as SYSTEM.</summary>
/// <param name="Problem">
/// <see langword="null"/> when only administrators can change it. Otherwise a code: <c>writable</c>, <c>readable</c> (a secret
/// folder only), <c>owner</c>, <c>unreadable</c>, <c>link</c>, <c>too-many</c> or <c>missing</c>.
/// </param>
/// <param name="Item">The file or folder the problem was found on.</param>
/// <param name="Account">The SID that could change it, for <c>writable</c> and <c>owner</c>.</param>
internal sealed record ProgramFolderVerdict(string Folder, string? Problem = null, string? Item = null, string? Account = null)
{
    internal bool Safe => Problem is null;
}

/// <summary>
/// Whether nobody but administrators can change the desktop program (ADR 0016, amendment 1). A task that runs a program as
/// SYSTEM hands SYSTEM to anybody who can replace that program or one of the files it loads.
/// </summary>
/// <remarks>
/// <para>
/// <b>Every file and folder of the program, and every folder above it.</b> Any right to write, create, delete or change
/// permissions is enough, in the folders above too: if the program is removed and the task is not, nobody but an
/// administrator may put another program where the task looks. The drive's root is the exception when it is not the
/// program's own parent, because every user may create a folder in <c>C:\</c>: there only what moves a folder of the path
/// aside counts.
/// </para>
/// <para>
/// <b>A secret folder</b> (ADR 0017, the mail server's password) must not be readable either, by anybody else, in any file
/// inside it. Above it only what moves it aside counts: a folder created where it was would hold no password.
/// </para>
/// <para>
/// <b>It leans unsafe.</b> An entry it cannot read, a link, more items than it reads, and an owner it cannot confirm is an
/// administrator all say no. A deny entry does not make up for an allow one. Administrators by nested groups read as not
/// administrators, as in the audit.
/// </para>
/// </remarks>
/// <param name="exists">Whether the folder is there; the file system's answer unless a test gives another.</param>
internal sealed class ProgramFolder(Func<string, bool, ItemSecurity> read, Func<string, IEnumerable<(string Path, bool Directory)>> children,
    Func<IReadOnlySet<string>?> administrators, Func<string, bool>? exists = null)
{
    internal const int MaxItems = 5000;

    private const string LocalSystem = "S-1-5-18";
    private const string Administrators = "S-1-5-32-544";
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string OwnerRights = "S-1-3-4";
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;
    private const int GenericRead = unchecked((int)0x80000000);

    /// <summary>What lets the holder read a file's content or list a folder.</summary>
    private const int Read = (int)FileSystemRights.ReadData | GenericRead;

    /// <summary>What lets the holder put another file where one of the program's is, or give themselves that right.</summary>
    private const int Replace = (int)(FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership) | GenericAll | GenericWrite;

    /// <summary>What lets the holder move a folder of the drive's root aside, or give themselves that right.</summary>
    private const int Unseat = (int)(FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership) | GenericAll;

    internal static ProgramFolder ForThisHost() => new(ReadSecurity, Children, LocalAdministrators.ReadMemberSids);

    /// <param name="secret">Reading counts too, and above the folder only moving it aside does.</param>
    internal ProgramFolderVerdict Check(string folder, bool secret = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(folder);
        folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        if (!(exists ?? Directory.Exists)(folder)) return new(folder, "missing", folder);
        var trusted = new HashSet<string>([LocalSystem, Administrators, TrustedInstaller], StringComparer.OrdinalIgnoreCase);
        trusted.UnionWith(administrators() ?? new HashSet<string>());
        var item = folder;
        try
        {
            var guarded = secret ? Replace | Read : Replace;
            if (Judge(folder, true, guarded, trusted) is { } inside) return inside;
            var pending = new Stack<string>([folder]);
            var seen = 0;
            while (pending.Count > 0)
            {
                var listed = item = pending.Pop();
                foreach (var (path, directory) in children(listed))
                {
                    item = path;
                    if (++seen > MaxItems) return new(folder, "too-many", path);
                    if (Judge(path, directory, guarded, trusted) is { } found) return found;
                    if (directory) pending.Push(path);
                }
            }
            var own = Path.GetDirectoryName(folder);
            for (var parent = own; parent is not null; parent = Path.GetDirectoryName(parent))
            {
                item = parent;
                var rights = !secret && (parent == own || Path.GetDirectoryName(parent) is not null) ? Replace : Unseat;
                if (Judge(parent, true, rights, trusted) is { } above) return above;
            }
            return new(folder);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SystemException)
        {
            return new(folder, "unreadable", item);
        }

        ProgramFolderVerdict? Judge(string path, bool directory, int rights, HashSet<string> safe)
        {
            var security = read(path, directory);
            if (security.Link) return new(folder, "link", path);
            if (!safe.Contains(security.Owner)) return new(folder, "owner", path, security.Owner);
            // OWNER RIGHTS stands for the owner, who was just found to be an administrator.
            var writer = security.Entries.FirstOrDefault(entry => entry is { Allow: true, InheritOnly: false } && (entry.Rights & rights) != 0 &&
                !safe.Contains(entry.Sid) && !string.Equals(entry.Sid, OwnerRights, StringComparison.OrdinalIgnoreCase));
            return writer is null ? null : new(folder, (writer.Rights & rights & ~Read) == 0 ? "readable" : "writable", path, writer.Sid);
        }
    }

    private static ItemSecurity ReadSecurity(string path, bool directory)
    {
        FileSystemSecurity security = directory ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
        var owner = security.GetOwner(typeof(SecurityIdentifier))?.Value ?? throw new UnauthorizedAccessException("No owner could be read.");
        var entries = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(rule => new FolderEntry(rule.IdentityReference.Value, (int)rule.FileSystemRights, rule.AccessControlType == AccessControlType.Allow,
                rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)))
            .ToArray();
        return new(owner, entries, File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint));
    }

    private static IEnumerable<(string Path, bool Directory)> Children(string directory) =>
        new DirectoryInfo(directory).EnumerateFileSystemInfos().Select(info => (info.FullName, info is DirectoryInfo));
}
