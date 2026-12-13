using System.Text.Json.Nodes;
using WPShield.Evidence;
using WPShield.Evidence.Proposals;
using Xunit;

namespace WPShield.Evidence.Tests;

/// <summary>
/// ADR 0016, stage 1, in the portable part: the switch only its confirmation turns on, whether the web rule is still as
/// WPShield made it, and whether anybody is reading the logs now. Synthetic RFC 5737 and RFC 3849 addresses only.
/// </summary>
public sealed class WebAutomaticTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 12, 0, 0, TimeSpan.Zero);
    private static readonly string[] Addresses = ["203.0.113.7", "203.0.113.8", "2001:db8::7"];
    private readonly string directory = Path.Combine(Path.GetTempPath(), "wpshield-webauto-tests", Guid.NewGuid().ToString("N"));

    public WebAutomaticTests() => Directory.CreateDirectory(directory);

    public void Dispose()
    {
        try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string DbPath => Path.Combine(directory, EvidenceStore.FileName);

    /// <summary>The rule as Windows gives it back: an IPv4 address with its mask, an IPv6 one as a range of itself, in its own order.</summary>
    private static FirewallRule Made(bool enabled = true) => new(enabled, true, false, 6, "80,443",
        "2001:db8::7-2001:db8::7,203.0.113.8/255.255.255.255,203.0.113.7/255.255.255.255", int.MaxValue, null, WebBlockRule.Name,
        Group: ProposalCommands.Group, Description: ProposalCommands.WebDescription(Addresses, Now, 90, 7));

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ARuleAsWPShieldMadeItIsUntouchedWhateverItsSwitchSays(bool enabled)
    {
        Assert.True(WebBlockRule.Untouched(Made(enabled)));
        // The review date is still found beside the fingerprint.
        Assert.Equal(new DateOnly(2027, 3, 12), ProposalCommands.ReviewDateIn(Made().Description));
    }

    /// <summary>The commands print the same description, so a rule filled by the script is one the refresh may keep up to date.</summary>
    [Fact]
    public void TheScriptMarksTheRuleLikeTheDesktop() =>
        Assert.Contains("-Description '" + Made().Description + "'", ProposalCommands.ForWebRule(Addresses, Now, 90, 7).Apply, StringComparison.Ordinal);

    public static TheoryData<string> Changes => ["added", "removed", "other", "range", "everybody", "port", "protocol", "allow", "profile",
        "program", "service", "any-service", "package", "user", "earlier-version", "no-description", "edited-description", "other-list"];

    [Theory]
    [MemberData(nameof(Changes))]
    public void AnyChangeByHandIsSeen(string change)
    {
        var made = Made();
        var changed = change switch
        {
            "added" => made with { RemoteAddresses = made.RemoteAddresses + ",198.51.100.20" },
            "removed" => made with { RemoteAddresses = "203.0.113.8/255.255.255.255,203.0.113.7/255.255.255.255" },
            "other" => made with { RemoteAddresses = made.RemoteAddresses!.Replace("203.0.113.8", "203.0.113.9", StringComparison.Ordinal) },
            "range" => made with { RemoteAddresses = "2001:db8::7,203.0.113.7-203.0.113.8" },
            "everybody" => made with { RemoteAddresses = "*" },
            "port" => made with { LocalPorts = "80,443,8080" },
            "protocol" => made with { Protocol = 256, LocalPorts = "*" },
            "allow" => made with { Allow = true },
            "profile" => made with { Profiles = 3 },
            "program" => made with { Application = @"C:\example\server.exe" },
            "service" => made with { Service = "example" },
            "any-service" => made with { Service = "*" },
            "package" => made with { AppPackage = "S-1-15-2-1" },
            "user" => made with { UserOwner = "S-1-5-21-1" },
            "earlier-version" => made with { Description = made.Description![..made.Description!.IndexOf("; list ", StringComparison.Ordinal)] },
            "no-description" => made with { Description = null },
            "edited-description" => made with { Description = made.Description + " - checked by me" },
            _ => made with { Description = ProposalCommands.WebDescription(["203.0.113.7"], Now, 90, 7) }
        };

        Assert.False(WebBlockRule.Untouched(changed));
    }

    [Fact]
    public void TheFingerprintIsOfTheListNotOfItsOrder()
    {
        Assert.Equal(WebBlockRule.Fingerprint(Addresses), WebBlockRule.Fingerprint([.. Addresses.Reverse(), Addresses[0]]));
        Assert.NotEqual(WebBlockRule.Fingerprint(Addresses), WebBlockRule.Fingerprint(Addresses[1..]));
    }

    /// <summary>A general editor may turn it off and back to its default, and never on: the confirmation shows the sites first.</summary>
    [Fact]
    public void OnlyTheConfirmationTurnsItOn()
    {
        using var store = EvidenceStore.OpenForWriting(DbPath);
        var settings = new EvidenceSettings(store);
        Assert.False(ProposalSettings.ReadWebAuto(settings));

        var refused = Assert.Throws<ArgumentException>(() => settings.Set(ProposalSettings.WebAuto, "true", "operator", "test"));
        Assert.Contains("turned on in the desktop", refused.Message, StringComparison.Ordinal);
        Assert.False(ProposalSettings.ReadWebAuto(settings));
        Assert.Empty(settings.History(ProposalSettings.WebAuto));

        settings.Set(ProposalSettings.WebAuto, "true", "operator", "test", confirmed: true);
        Assert.True(ProposalSettings.ReadWebAuto(settings));
        settings.Set(ProposalSettings.WebAuto, "false", "operator", "test");
        Assert.False(ProposalSettings.ReadWebAuto(settings));
        settings.Set(ProposalSettings.WebAuto, "true", "operator", "test", confirmed: true);
        settings.Reset(ProposalSettings.WebAuto, "operator", "test");
        Assert.False(ProposalSettings.ReadWebAuto(settings));
        // Every change is in the history with who made it, the confirmed ones like the rest.
        Assert.Equal(4, settings.History(ProposalSettings.WebAuto).Count);

        Assert.Null(SettingCatalog.All["mcp.host_details"].NeedsConfirmation(JsonValue.Create(true)));
        Assert.Null(SettingCatalog.All[ProposalSettings.WebAuto].NeedsConfirmation(JsonValue.Create(false)));
    }

    /// <summary>A gap days ago is not the sensor being stopped, and the sensor running is not a log being read.</summary>
    [Theory]
    [InlineData("iis-w3svc4", "collected", 0, true)]
    [InlineData("iis-w3svc4", "collected", 1, true)]
    [InlineData("iis-w3svc4", "collected", 10, true)]
    [InlineData("iis-w3svc4", "collected", 16, false)]
    [InlineData("iis-w3svc4", "unavailable", 0, false)]
    [InlineData(WebEvidenceWriter.SensorSource, "collected", 0, false)]
    public void RecordingMeansThatASitesLogIsReadNow(string source, string status, int minutesAgo, bool recording)
    {
        using (var writable = EvidenceStore.OpenForWriting(DbPath))
        {
            var writer = new EvidenceWriter(writable);
            writer.BeginCoverage("iis-w3svc9", Now.AddDays(-6), Now.AddDays(-5), "unavailable", "synthetic");
            writer.BeginCoverage(source, Now.AddDays(-2), Now.AddMinutes(-minutesAgo), status);
        }
        using var store = EvidenceStore.OpenReadOnly(DbPath);

        var set = new WebBlockQueries(store).Build(Now, WebBlockOptions.Default, _ => null, _ => false);

        Assert.Equal(recording, set.Recording);
    }
}
