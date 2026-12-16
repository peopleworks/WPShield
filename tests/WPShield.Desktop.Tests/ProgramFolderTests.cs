using System.IO;
using System.Security.AccessControl;
using WPShield.Cli.Host;
using Xunit;

namespace WPShield.Desktop.Tests;

/// <summary>
/// Whether only administrators can change the program a SYSTEM task would run (ADR 0016, amendment 1). The permissions are
/// made up; the folder is a real, empty temporary one, because the check starts by asking whether it exists.
/// </summary>
public sealed class ProgramFolderTests : IDisposable
{
    private const string LocalSystem = "S-1-5-18";
    private const string Administrators = "S-1-5-32-544";
    private const string Users = "S-1-5-32-545";
    private const string AuthenticatedUsers = "S-1-5-11";
    private const string Operator = "S-1-5-21-1-2-3-1001";
    private const int Full = (int)FileSystemRights.FullControl;
    private const int ReadAndExecute = (int)FileSystemRights.ReadAndExecute;

    private readonly DirectoryInfo directory = Directory.CreateTempSubdirectory("wpshield-program-folder-");
    private readonly Dictionary<string, ItemSecurity> security = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<(string, bool)>> tree = new(StringComparer.OrdinalIgnoreCase);
    private IReadOnlySet<string>? administrators = new HashSet<string> { Operator };

    private string Folder => directory.FullName;

    private static ItemSecurity Locked(string owner = Administrators, params FolderEntry[] more) =>
        new(owner, [new(LocalSystem, Full, true), new(Administrators, Full, true), new(Users, ReadAndExecute, true), .. more]);

    private string Child(string parent, string name, bool isDirectory, ItemSecurity? item = null)
    {
        var path = Path.Combine(parent, name);
        if (!tree.TryGetValue(parent, out var children)) tree[parent] = children = [];
        children.Add((path, isDirectory));
        security[path] = item ?? Locked();
        return path;
    }

    private ProgramFolderVerdict Check(bool secret = false) => new ProgramFolder(
        (path, _) => security.TryGetValue(Path.TrimEndingDirectorySeparator(path), out var item) ? item : Locked(),
        path => tree.TryGetValue(path, out var children) ? children : [],
        () => administrators).Check(Folder, secret);

    private static ItemSecurity Secret(string owner = Administrators, params FolderEntry[] more) =>
        new(owner, [new(LocalSystem, Full, true), new(Administrators, Full, true), .. more]);

    /// <summary>
    /// The mail server's password (ADR 0017): nobody else may read it either. Above it, a right to create counts for nothing -
    /// a folder made where it was would hold no password - and only what moves it aside does.
    /// </summary>
    [Fact]
    public void ASecretFolderMustNotBeReadableAndAboveItOnlyMovingItAsideCounts()
    {
        security[Folder] = Secret();
        var file = Child(Folder, "mail.bin", false, Secret(LocalSystem));
        var parent = Path.GetDirectoryName(Folder)!;
        security[parent] = Locked(more: new FolderEntry(Users, (int)(FileSystemRights.AppendData | FileSystemRights.WriteData), true));
        Assert.True(Check(secret: true).Safe, Check(secret: true).ToString());
        Assert.Equal("writable", Check().Problem);

        security[parent] = Locked(more: new FolderEntry(Users, (int)FileSystemRights.DeleteSubdirectoriesAndFiles, true));
        Assert.Equal(new ProgramFolderVerdict(Folder, "writable", parent, Users), Check(secret: true));

        security[parent] = Locked();
        security[file] = Secret(more: new FolderEntry(Users, (int)FileSystemRights.ReadAndExecute, true));
        Assert.Equal(new ProgramFolderVerdict(Folder, "readable", file, Users), Check(secret: true));
        security[file] = Secret(more: new FolderEntry(Operator, unchecked((int)0x80000000), true));
        Assert.True(Check(secret: true).Safe, "A direct member of Administrators may read it.");
        security[file] = Secret(more: new FolderEntry(AuthenticatedUsers, unchecked((int)0x80000000), true));
        Assert.Equal("readable", Check(secret: true).Problem);
        security[file] = Secret(more: new FolderEntry(AuthenticatedUsers, (int)FileSystemRights.Write, true));
        Assert.Equal("writable", Check(secret: true).Problem);
    }

    /// <summary>The ordinary shape: administrators and SYSTEM change it, users read it, and on the drive users may create folders.</summary>
    [Fact]
    public void AFolderOnlyAdministratorsCanChangeIsSafe()
    {
        var runtimes = Child(Folder, "runtimes", true);
        Child(runtimes, "native.dll", false);
        Child(Folder, "WPShield.Desktop.exe", false, Locked(Operator));
        security[Path.GetPathRoot(Folder)!] = Locked(LocalSystem, new FolderEntry(AuthenticatedUsers, (int)FileSystemRights.AppendData, true),
            new FolderEntry(AuthenticatedUsers, (int)FileSystemRights.Modify, true, InheritOnly: true));

        Assert.True(Check().Safe, Check().ToString());
    }

    [Fact]
    public void OneFileAnybodyCanWriteDeepInsideMakesItUnsafe()
    {
        var runtimes = Child(Folder, "runtimes", true);
        var file = Child(runtimes, "native.dll", false, Locked(more: new FolderEntry(Users, (int)FileSystemRights.Write, true)));

        Assert.Equal(new ProgramFolderVerdict(Folder, "writable", file, Users), Check());
    }

    /// <summary>Deleting is replacing, and a right to change permissions is a right to everything.</summary>
    [Theory]
    [InlineData((int)FileSystemRights.Delete)]
    [InlineData((int)FileSystemRights.DeleteSubdirectoriesAndFiles)]
    [InlineData((int)FileSystemRights.ChangePermissions)]
    [InlineData((int)FileSystemRights.TakeOwnership)]
    [InlineData((int)FileSystemRights.AppendData)]
    [InlineData(0x40000000)]
    [InlineData(0x10000000)]
    public void AnyRightToReplaceIsEnough(int rights)
    {
        security[Folder] = Locked(more: new FolderEntry(AuthenticatedUsers, rights, true));

        Assert.Equal("writable", Check().Problem);
    }

    /// <summary>An entry for what is created later, and the owner's own entry, are not somebody else's right on this item.</summary>
    [Fact]
    public void InheritOnlyAndOwnerRightsEntriesAreNotWriters()
    {
        security[Folder] = Locked(more: [new FolderEntry("S-1-3-0", Full, true, InheritOnly: true), new FolderEntry("S-1-3-4", Full, true),
            new FolderEntry(Users, Full, false)]);

        Assert.True(Check().Safe);
    }

    /// <summary>A deny entry does not make up for an allow one: the check leans unsafe.</summary>
    [Fact]
    public void ADenyDoesNotRescueAnAllow()
    {
        security[Folder] = Locked(more: [new FolderEntry(Users, Full, true), new FolderEntry(Users, Full, false)]);

        Assert.Equal("writable", Check().Problem);
    }

    /// <summary>The owner can always change the permissions, so it must be an administrator this computer knows.</summary>
    [Fact]
    public void AnOwnerNotKnownAsAnAdministratorIsUnsafe()
    {
        var file = Child(Folder, "WPShield.Desktop.exe", false, Locked(Operator));
        Assert.True(Check().Safe);

        administrators = null;
        Assert.Equal(new ProgramFolderVerdict(Folder, "owner", file, Operator), Check());
    }

    /// <summary>
    /// Above the program, creating a folder is enough too: with the program gone and the task left, it would choose what SYSTEM
    /// runs. Only on the drive's root, where every user may create a folder, does just moving a folder aside count.
    /// </summary>
    [Fact]
    public void AboveTheProgramCreatingCountsExceptOnTheRoot()
    {
        var parent = Path.GetDirectoryName(Folder)!;
        security[parent] = Locked(more: new FolderEntry(Users, (int)FileSystemRights.AppendData, true));
        Assert.Equal(new ProgramFolderVerdict(Folder, "writable", parent, Users), Check());

        security.Remove(parent);
        var root = Path.GetPathRoot(Folder)!;
        security[root] = Locked(more: new FolderEntry(Users, (int)(FileSystemRights.WriteData | FileSystemRights.AppendData), true));
        Assert.True(Check().Safe);

        security[root] = Locked(more: new FolderEntry(Users, (int)FileSystemRights.Delete, true));
        Assert.Equal(new ProgramFolderVerdict(Folder, "writable", root, Users), Check());
    }

    /// <summary>A program right under the drive's root: once removed, any user could create its folder again.</summary>
    [Fact]
    public void AFolderRightUnderTheRootIsUnsafe()
    {
        const string Program = @"C:\WPShieldDesktop";
        var verdict = new ProgramFolder(
            (path, _) => path == @"C:\" ? Locked(more: new FolderEntry(AuthenticatedUsers, (int)FileSystemRights.AppendData, true)) : Locked(),
            _ => [], () => administrators, path => path == Program).Check(Program);

        Assert.Equal(new ProgramFolderVerdict(Program, "writable", @"C:\", AuthenticatedUsers), verdict);
    }

    [Fact]
    public void WhatCannotBeReadOrFollowedIsUnsafe()
    {
        var link = Child(Folder, "plugins", true, Locked() with { Link = true });
        Assert.Equal(new ProgramFolderVerdict(Folder, "link", link), Check());

        security.Remove(link);
        var hidden = Path.Combine(Folder, "plugins");
        var verdict = new ProgramFolder((path, _) => path == hidden ? throw new UnauthorizedAccessException() : Locked(),
            path => tree.TryGetValue(path, out var children) ? children : [], () => administrators).Check(Folder);
        Assert.Equal(new ProgramFolderVerdict(Folder, "unreadable", hidden), verdict);

        Assert.Equal("missing", new ProgramFolder((_, _) => Locked(), _ => [], () => null).Check(Path.Combine(Folder, "gone")).Problem);
    }

    [Fact]
    public void MoreItemsThanItReadsIsUnsafe()
    {
        for (var i = 0; i <= ProgramFolder.MaxItems; i++) Child(Folder, $"file{i}.dll", false);

        Assert.Equal("too-many", Check().Problem);
    }

    /// <summary>The real reader on a real folder made by this test: it reads, writes nothing, and names whoever can change it.</summary>
    [Fact]
    public void TheRealReaderAnswersForAFolderItCanRead()
    {
        File.WriteAllText(Path.Combine(Folder, "marker.txt"), "synthetic");

        var verdict = ProgramFolder.ForThisHost().Check(Folder);

        Assert.Equal(Folder, verdict.Folder);
        Assert.True(verdict.Safe || verdict.Problem is "writable" or "owner", verdict.ToString());
        Assert.Equal("synthetic", File.ReadAllText(Path.Combine(Folder, "marker.txt")));
    }

    public void Dispose() => directory.Delete(recursive: true);
}
