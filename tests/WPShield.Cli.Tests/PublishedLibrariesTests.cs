using System.Diagnostics;
using System.Reflection;

namespace WPShield.Cli.Tests;

/// <summary>
/// The gateway and <c>wpshield.exe</c> share one copy of each library, so <c>wpshield publish</c> compares each program's
/// <c>deps.json</c> with the directory (ADR 0003, amendment 1). ModelContextProtocol 2.5.0 is the case it was written for:
/// <c>wpshield.exe</c> was built with Microsoft.Extensions 11, the directory kept the gateway's 10, and every test passed.
/// </summary>
public sealed class PublishedLibrariesTests : IDisposable
{
    private static readonly Version Ten = new(10, 0, 0, 0);
    private static readonly Version Eleven = new(11, 0, 0, 0);
    private static readonly Version Patch15 = new(10, 0, 1526, 53008);
    private static readonly Version Patch16 = new(10, 0, 1626, 57010);

    private readonly string _root = Path.Combine(
        AppContext.BaseDirectory, "published-libraries-tests", Guid.NewGuid().ToString("N"));

    [Fact]
    public void ALowerAssemblyVersion_IsRefused_BecauseItDoesNotLoad()
    {
        var built = new PublishedLibraries.Expected("Microsoft.Extensions.Options.dll", Eleven, new Version(11, 0, 126, 57004));

        var disagreement = PublishedLibraries.Disagreement("wpshield.exe", built, new PublishedLibraries.Found(Ten, Patch16));

        Assert.NotNull(disagreement);
        Assert.Contains("Microsoft.Extensions.Options.dll is 10.0.0.0 (file 10.0.1626.57010) in the directory", disagreement, StringComparison.Ordinal);
        Assert.Contains("built with 11.0.0.0 (file 11.0.126.57004): a lower version does not load", disagreement, StringComparison.Ordinal);
    }

    /// <summary>A higher version loads, which is why it is refused: the program would run a release nobody tested it with.</summary>
    [Fact]
    public void AHigherAssemblyVersion_IsRefused_BecauseTheProgramWasNeverBuiltWithIt()
    {
        var built = new PublishedLibraries.Expected("Microsoft.Extensions.Options.dll", Ten, Patch16);

        var disagreement = PublishedLibraries.Disagreement(
            "WPShield.Gateway.exe", built, new PublishedLibraries.Found(Eleven, new Version(11, 0, 126, 57004)));

        Assert.NotNull(disagreement);
        Assert.Contains("another release than it was built and tested with", disagreement, StringComparison.Ordinal);
    }

    [Fact]
    public void AnOlderPatch_IsRefused_BecauseItLacksFixesTheProgramWasBuiltWith()
    {
        var built = new PublishedLibraries.Expected("System.Diagnostics.EventLog.dll", Ten, Patch16);

        var disagreement = PublishedLibraries.Disagreement("wpshield.exe", built, new PublishedLibraries.Found(Ten, Patch15));

        Assert.NotNull(disagreement);
        Assert.Contains("an older patch than it was built with", disagreement, StringComparison.Ordinal);
    }

    /// <summary>The same release, serviced: what a patched shared runtime gives a program too.</summary>
    [Fact]
    public void ANewerPatchOfTheSameRelease_IsAccepted()
    {
        var built = new PublishedLibraries.Expected("System.Diagnostics.EventLog.dll", Ten, Patch15);

        Assert.Null(PublishedLibraries.Disagreement("wpshield.exe", built, new PublishedLibraries.Found(Ten, Patch16)));
    }

    [Fact]
    public void TheCopyTheProgramWasBuiltWith_IsAccepted()
    {
        var built = new PublishedLibraries.Expected("System.Diagnostics.EventLog.dll", Ten, Patch16);

        Assert.Null(PublishedLibraries.Disagreement("wpshield.exe", built, new PublishedLibraries.Found(Ten, Patch16)));
    }

    [Fact]
    public void AMissingCopy_IsRefused()
    {
        var built = new PublishedLibraries.Expected("System.Diagnostics.EventLog.dll", Ten, Patch16);

        var disagreement = PublishedLibraries.Disagreement("wpshield.exe", built, found: null);

        Assert.NotNull(disagreement);
        Assert.Contains("System.Diagnostics.EventLog.dll is missing", disagreement, StringComparison.Ordinal);
    }

    [Fact]
    public void ACopyThatIsNotAnAssembly_IsRefused()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "Library.dll");
        File.WriteAllText(path, "not an assembly");
        var built = new PublishedLibraries.Expected("Library.dll", Ten, Patch16);

        var disagreement = PublishedLibraries.Disagreement("wpshield.exe", built, PublishedLibraries.Inspect(path));

        Assert.NotNull(disagreement);
        Assert.Contains("Library.dll in the directory is not an assembly", disagreement, StringComparison.Ordinal);
    }

    /// <summary>
    /// Only the target the program runs on is read, and only its managed files: the program's own projects carry no
    /// version, and a native file is not loaded by one.
    /// </summary>
    [Fact]
    public void OnlyTheManagedFilesOfTheRuntimeTargetAreRead()
    {
        const string deps = """
            {
              "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0/win-x64", "signature": "" },
              "targets": {
                ".NETCoreApp,Version=v10.0": {
                  "Other/1.0.0": { "runtime": { "lib/net10.0/Other.dll": { "assemblyVersion": "1.0.0.0", "fileVersion": "1.0.0.0" } } }
                },
                ".NETCoreApp,Version=v10.0/win-x64": {
                  "wpshield/0.3.0": { "runtime": { "wpshield.dll": {} } },
                  "Microsoft.Extensions.Options/11.0.1": {
                    "runtime": {
                      "lib/net10.0/Microsoft.Extensions.Options.dll": { "assemblyVersion": "11.0.0.0", "fileVersion": "11.0.126.57004" }
                    }
                  },
                  "SQLitePCLRaw.lib.e_sqlite3/2.1.11": {
                    "native": { "runtimes/win-x64/native/e_sqlite3.dll": { "fileVersion": "0.0.0.0" } }
                  }
                }
              }
            }
            """;

        var expected = Assert.Single(PublishedLibraries.Read(deps, "wpshield.deps.json"));

        Assert.Equal("Microsoft.Extensions.Options.dll", expected.FileName);
        Assert.Equal(Eleven, expected.AssemblyVersion);
        Assert.Equal(new Version(11, 0, 126, 57004), expected.FileVersion);
    }

    [Theory]
    [InlineData("""{ "targets": {} }""")]
    [InlineData("""{ "runtimeTarget": { "name": "missing" }, "targets": {} }""")]
    [InlineData("""{ "runtimeTarget": { "name": "t" }, "targets": { "t": { "L/1": { "runtime": { "L.dll": { "assemblyVersion": "eleven" } } } } } }""")]
    [InlineData("not json")]
    public void ADepsFileThatCannotSayWhatTheProgramWasBuiltWith_IsRefused(string deps)
    {
        Assert.Throws<CliArgumentException>(() => PublishedLibraries.Read(deps, "wpshield.deps.json"));
    }

    [Fact]
    public void AProgramWithoutItsDepsFile_IsRefused()
    {
        Directory.CreateDirectory(_root);

        var exception = Assert.Throws<CliArgumentException>(() => PublishedLibraries.Check(_root, "Program.exe"));
        Assert.Contains("Program.deps.json", exception.Message, StringComparison.Ordinal);
    }

    /// <summary>The whole reading, on real files: a copy of this build's wpshield.dll, against a deps.json that names it.</summary>
    [Fact]
    public void TheDirectoryIsComparedFileByFileWithWhatTheProgramWasBuiltWith()
    {
        var source = typeof(PublishedLibraries).Assembly.Location;
        Directory.CreateDirectory(_root);
        File.Copy(source, Path.Combine(_root, "Library.dll"));
        var assembly = AssemblyName.GetAssemblyName(source).Version!;
        var info = FileVersionInfo.GetVersionInfo(source);
        var file = new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);

        WriteDeps(assembly, file);
        var same = PublishedLibraries.Check(_root, "Program.exe");
        Assert.Equal(1, same.Compared);
        Assert.Empty(same.Disagreements);

        WriteDeps(new Version(assembly.Major + 1, 0, 0, 0), file);
        var disagreement = Assert.Single(PublishedLibraries.Check(_root, "Program.exe").Disagreements);
        Assert.Contains("Program.exe: Library.dll is", disagreement, StringComparison.Ordinal);
        Assert.Contains("a lower version does not load", disagreement, StringComparison.Ordinal);
    }

    [Fact]
    public void ARefusalListsTheFirstDisagreementsAndCountsTheRest()
    {
        var disagreements = Enumerable.Range(1, PublishedLibraries.Listed + 5).Select(n => $"disagreement {n:D2}").ToArray();

        var refusal = PublishedLibraries.Refusal(disagreements);

        Assert.Contains($"{PublishedLibraries.Listed + 5} of their files disagree", refusal, StringComparison.Ordinal);
        Assert.Contains($"disagreement {PublishedLibraries.Listed:D2}", refusal, StringComparison.Ordinal);
        Assert.DoesNotContain($"disagreement {PublishedLibraries.Listed + 1:D2}", refusal, StringComparison.Ordinal);
        Assert.Contains("and 5 more.", refusal, StringComparison.Ordinal);
        Assert.Contains("must not be installed", refusal, StringComparison.Ordinal);
    }

    private void WriteDeps(Version assembly, Version file) =>
        File.WriteAllText(Path.Combine(_root, "Program.deps.json"), $$"""
            {
              "runtimeTarget": { "name": ".NETCoreApp,Version=v10.0/win-x64", "signature": "" },
              "targets": {
                ".NETCoreApp,Version=v10.0/win-x64": {
                  "Library/1.0.0": { "runtime": { "lib/net10.0/Library.dll": { "assemblyVersion": "{{assembly}}", "fileVersion": "{{file}}" } } }
                }
              }
            }
            """);

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }
}
