using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace WPShield.Cli.Tests;

/// <summary>
/// NOTICE.md calls its table the complete set of packages. A dependency update changes one line of
/// <c>Directory.Packages.props</c> and nobody opens the notice, so the claim is compared here with the file.
/// </summary>
public sealed partial class NoticeTests
{
    [Fact]
    public void TheNoticeNamesEveryPackageAtItsVersion()
    {
        var repository = Repository();
        var used = XDocument.Load(Path.Combine(repository, "Directory.Packages.props")).Descendants("PackageVersion")
            .ToDictionary(package => package.Attribute("Include")!.Value, package => package.Attribute("Version")!.Value, StringComparer.Ordinal);
        var named = Row().Matches(File.ReadAllText(Path.Combine(repository, "NOTICE.md")))
            .ToDictionary(row => row.Groups["name"].Value, row => row.Groups["version"].Value, StringComparer.Ordinal);

        Assert.NotEmpty(used);
        string[] wrong =
        [
            .. used.Where(package => !named.ContainsKey(package.Key)).Select(package => $"{package.Key} {package.Value} is not in NOTICE.md: add it with its licence"),
            .. used.Where(package => named.TryGetValue(package.Key, out var version) && version != package.Value)
                .Select(package => $"{package.Key} is {package.Value}, and NOTICE.md says {named[package.Key]}"),
            .. named.Keys.Where(name => !used.ContainsKey(name)).Select(name => $"{name} is in NOTICE.md and no longer used")
        ];
        Assert.True(wrong.Length == 0, string.Join(Environment.NewLine, wrong));
    }

    /// <summary>The tests run from their own output folder, inside the repository.</summary>
    private static string Repository()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Directory.Packages.props"))) directory = directory.Parent;
        return directory?.FullName ?? throw new InvalidOperationException("The tests do not run inside the repository.");
    }

    /// <summary>A row of the table of packages: its name in code, linked, then its version.</summary>
    [GeneratedRegex(@"^\| \[`(?<name>[^`]+)`\]\([^)]*\) \| (?<version>\S+) \|", RegexOptions.Multiline)]
    private static partial Regex Row();
}
