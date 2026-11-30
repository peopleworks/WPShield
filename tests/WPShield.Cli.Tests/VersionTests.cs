namespace WPShield.Cli.Tests;

/// <summary>
/// <c>wpshield version</c> names the commit a build came from. Every package of a release line carries the same
/// version number, so without the commit an operator cannot tell an old copy from a new one.
/// </summary>
public sealed class VersionTests
{
    [Fact]
    public void TheVersionLineNamesTheCommitAndTheResearchPreview()
    {
        var line = ProgramMain.VersionLine("0.2.0+9F4B7DB4A8B2CAF591517BAC4BE6A8EA35C8634D");

        Assert.Equal("WPShield 0.2.0 (commit 9f4b7db) - research preview, not approved for production traffic", line);
    }

    [Theory]
    [InlineData(null, "WPShield 0.0.0 (commit unknown)")]
    [InlineData("", "WPShield 0.0.0 (commit unknown)")]
    [InlineData("0.2.0", "WPShield 0.2.0 (commit unknown)")]
    [InlineData("0.2.0+abc", "WPShield 0.2.0 (commit unknown)")]
    [InlineData("0.2.0+not-a-commit-hash", "WPShield 0.2.0 (commit unknown)")]
    [InlineData("0.2.0-preview.1+0123456789abcdef", "WPShield 0.2.0-preview.1 (commit 0123456)")]
    public void AMissingOrMalformedCommitIsSaidNotGuessed(string? informational, string expected)
    {
        Assert.StartsWith(expected, ProgramMain.VersionLine(informational), StringComparison.Ordinal);
    }

    /// <summary>
    /// The SDK writes the commit into the informational version when it builds from a git checkout (Source Link).
    /// Read the attribute rather than capturing the console: other tests write to it in parallel.
    /// </summary>
    [Fact]
    public void ThisBuildCarriesItsCommit()
    {
        Assert.Matches(@"^WPShield \d+\.\d+\.\d+\S* \(commit [0-9a-f]{7}\) - research preview",
            ProgramMain.VersionLine(ProgramMain.InformationalVersion()));
    }
}
