using WPShield.Analyst;
using WPShield.Cli.Analyst;
using WPShield.Cli.Tests.Mcp;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Analyst;

/// <summary>
/// ADR 0010, amendment 1: the provider key saved in the Windows Credential Manager, read after the environment
/// variable, typed at a prompt that does not echo it, and never printed. Obviously fake keys only.
/// </summary>
public sealed class AnalystKeyStoreTests : IDisposable
{
    private const string SavedKey = "test-key-not-real-saved-0123456789";
    private const string EnvironmentKey = "test-key-not-real-environment-0123";
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;
    private readonly EvidenceTestStore store = new();
    private readonly Dictionary<string, string> environment = new(StringComparer.Ordinal);
    private readonly MemoryKeys keys = new();
    private string? typed;

    public void Dispose() => store.Dispose();

    private sealed class MemoryKeys : IAnalystKeyStore
    {
        internal readonly Dictionary<string, string> Values = new(StringComparer.Ordinal);

        public string? Read(string provider) => Values.GetValueOrDefault(provider);

        public DateTimeOffset? SavedAt(string provider) => Values.ContainsKey(provider) ? Now : null;

        public void Save(string provider, string key) => Values[provider] = key;

        public bool Remove(string provider) => Values.Remove(provider);
    }

    private AnalystHost Host() => new(store.Path, () => true, name => environment.GetValueOrDefault(name), _ => false,
        new FixedClock(Now), (_, _) => throw new InvalidOperationException("No provider in this test."))
    {
        Keys = keys,
        ReadSecret = _ => typed
    };

    private (int Exit, string Output, string Error) Run(params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = AnalystCommand.Run(args, output, error, Host(), CancellationToken.None);
        return (exit, output.ToString(), error.ToString());
    }

    private void Enable()
    {
        store.Covered(Now.AddHours(-30), Now);
        store.Setting(AnalystSettings.Provider, "\"relay\"");
        store.Setting(AnalystSettings.RelayUrl, "\"https://relay.example\"");
        store.Setting(AnalystSettings.Enabled, "true");
    }

    [Fact]
    public void TheEnvironmentVariableIsReadFirstAndASavedKeySecond()
    {
        var host = Host();
        Assert.Equal(new AnalystKeyLookup(null, null, false, null), host.ResolveKey("relay"));

        keys.Values["relay"] = SavedKey;
        Assert.Equal(new AnalystKeyLookup(SavedKey, AnalystKeyLookup.CredentialManager, false, null), host.ResolveKey("relay"));

        environment["RELAY_API_KEY"] = EnvironmentKey;
        Assert.Equal(new AnalystKeyLookup(EnvironmentKey, AnalystKeyLookup.Environment, true, null), host.ResolveKey("relay"));
    }

    /// <summary>Seen on a server: a value too short to be a key stopped the analyst before it tried the saved key.</summary>
    [Theory]
    [InlineData("\u0016", "shorter than 8 characters")]
    [InlineData("pwr", "shorter than 8 characters")]
    [InlineData("test-key-not-real\u0016-pasted", "invisible character")]
    public async Task AVariableThatCannotBeAKeyIsIgnoredAndTheSavedKeyIsTheOneSent(string value, string reason)
    {
        Enable();
        keys.Values["relay"] = SavedKey;
        environment["RELAY_API_KEY"] = value;
        string? sent = null;
        var host = Host() with
        {
            Providers = (_, key) =>
            {
                sent = key;
                return SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", "ok"));
            }
        };

        var lookup = host.ResolveKey("relay");
        Assert.Equal((SavedKey, AnalystKeyLookup.CredentialManager, false), (lookup.Key, lookup.Source, lookup.Both));
        Assert.Contains(reason, lookup.VariableProblem, StringComparison.Ordinal);

        var service = new AnalystService(host, store.Path);
        Assert.Null(service.Status().RunBlocker);
        var check = await service.TestAsync(CancellationToken.None);
        Assert.Equal(AnalystKeyLookup.CredentialManager, check.KeySource);
        Assert.True(sent == SavedKey, "The saved key must be the one sent, never the variable.");

        var status = Run("status").Output;
        Assert.Contains("present, from the Windows Credential Manager", status, StringComparison.Ordinal);
        Assert.Contains("RELAY_API_KEY is also set, but it", status, StringComparison.Ordinal);
        Assert.Contains("it is ignored and the saved key is used", status, StringComparison.Ordinal);
        Assert.DoesNotContain("A run would be refused now", status, StringComparison.Ordinal);
        Assert.DoesNotContain(SavedKey, status, StringComparison.Ordinal);
        Assert.DoesNotContain("test-key-not-real", status, StringComparison.Ordinal);

        typed = SavedKey;
        Assert.Contains("it is ignored and the saved key is used", Run("key", "set", "relay").Output, StringComparison.Ordinal);
        var removed = Run("key", "remove", "relay").Output;
        Assert.Contains("the analyst ignores it", removed, StringComparison.Ordinal);
        Assert.DoesNotContain("keeps using it", removed, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheRemovalNamesTheMachineScopeOnlyWhenTheVariableIsAlsoThere(bool machineWide)
    {
        Enable();
        environment["RELAY_API_KEY"] = "\u0016";
        var host = Host() with { MachineScoped = name => machineWide && name == "RELAY_API_KEY" };
        using var opened = EvidenceStore.OpenReadOnly(store.Path);

        var blocker = AnalystCommand.Blocker(AnalystConfiguration.Read(new EvidenceSettings(opened)), host);

        Assert.Contains("SetEnvironmentVariable('RELAY_API_KEY', $null, 'User')", blocker, StringComparison.Ordinal);
        Assert.Equal(machineWide, blocker!.Contains("'Machine'", StringComparison.Ordinal));
    }

    [Fact]
    public void AVariableThatCannotBeAKeyIsRefusedWithTheReasonWhenNoKeyIsSaved()
    {
        Enable();
        environment["RELAY_API_KEY"] = "test-key-not-real\u0016-pasted";

        var lookup = Host().ResolveKey("relay");
        Assert.Null(lookup.Key);
        Assert.Null(lookup.Source);
        Assert.Contains("invisible character", lookup.VariableProblem, StringComparison.Ordinal);

        using var opened = EvidenceStore.OpenReadOnly(store.Path);
        var blocker = AnalystCommand.Blocker(AnalystConfiguration.Read(new EvidenceSettings(opened)), Host());
        Assert.NotNull(blocker);
        Assert.Contains("RELAY_API_KEY is set in this account's environment, but it contains", blocker, StringComparison.Ordinal);
        Assert.Contains("no key is saved", blocker, StringComparison.Ordinal);
        Assert.Contains("wpshield analyst key set relay", blocker, StringComparison.Ordinal);
        Assert.Contains("SetEnvironmentVariable('RELAY_API_KEY', $null, 'User')", blocker, StringComparison.Ordinal);
        Assert.DoesNotContain("not-real", blocker, StringComparison.Ordinal);
        Assert.Contains("RELAY_API_KEY is set in this account's environment", Run("status").Output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("  " + EnvironmentKey + "\r\n")]
    [InlineData("\t" + EnvironmentKey + " ")]
    public void SurroundingWhitespaceInTheVariableIsTrimmedAsAPastedKeyIs(string value)
    {
        environment["RELAY_API_KEY"] = value;

        var lookup = Host().ResolveKey("relay");

        Assert.Equal(EnvironmentKey, lookup.Key);
        Assert.Null(lookup.VariableProblem);
        Assert.DoesNotContain(EnvironmentKey, new AnalystService(Host(), store.Path).Redact("echo " + EnvironmentKey), StringComparison.Ordinal);
    }
    [Fact]
    public void AKeySetAtThePromptIsSavedAndNeverPrinted()
    {
        typed = "  " + SavedKey + "  ";

        var (exit, output, _) = Run("key", "set", "relay");

        Assert.Equal(0, exit);
        Assert.Equal(SavedKey, keys.Values["relay"]);
        Assert.Contains("Saved the relay key in this account's Windows Credential Manager as WPShield/analyst/relay", output, StringComparison.Ordinal);
        Assert.Contains("never shown again", output, StringComparison.Ordinal);
        Assert.DoesNotContain(SavedKey, output, StringComparison.Ordinal);
    }

    [Fact]
    public void OpenAIUsesItsOwnCredentialTargetAndItsEnvironmentVariableTakesPriority()
    {
        typed = SavedKey;

        var (exit, output, _) = Run("key", "set", "openai");

        Assert.Equal(0, exit);
        Assert.Contains("Saved the openai key", output, StringComparison.Ordinal);
        Assert.Contains("WPShield/analyst/openai", output, StringComparison.Ordinal);
        Assert.Equal("WPShield/analyst/openai", AnalystKeys.TargetName("openai"));
        Assert.DoesNotContain(SavedKey, output, StringComparison.Ordinal);
        var host = Host();
        Assert.Equal(new AnalystKeyLookup(SavedKey, AnalystKeyLookup.CredentialManager, false, null), host.ResolveKey("openai"));

        environment["OPENAI_API_KEY"] = EnvironmentKey;
        Assert.Equal(new AnalystKeyLookup(EnvironmentKey, AnalystKeyLookup.Environment, true, null), host.ResolveKey("openai"));
        var service = new AnalystService(host, store.Path);
        Assert.Equal("[redacted] [redacted]", service.Redact(SavedKey + " " + EnvironmentKey));
    }

    [Fact]
    public void SavingWhileTheVariableIsSetSaysWhichOneIsUsed()
    {
        environment["RELAY_API_KEY"] = EnvironmentKey;
        typed = SavedKey;

        var (_, output, _) = Run("key", "set", "relay");

        Assert.Contains("RELAY_API_KEY is also set in this account's environment, and it is read first", output, StringComparison.Ordinal);
        Assert.DoesNotContain(EnvironmentKey, output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "The key is empty.")]
    [InlineData("short", "shorter than 8 characters")]
    [InlineData("test-key not-real-with-a-space", "contains a space")]
    [InlineData("test-key-not-real\nsecond-line", "contains a space")]
    public void ABadKeyIsRefusedWithAHintAndNothingIsSaved(string? key, string hint)
    {
        typed = key;

        var exception = Assert.Throws<CliArgumentException>(() => Run("key", "set", "relay"));

        Assert.Contains(hint, exception.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was saved.", exception.Message, StringComparison.Ordinal);
        Assert.Empty(keys.Values);
    }

    [Theory]
    [InlineData("key")]
    [InlineData("key", "set")]
    [InlineData("key", "show", "relay")]
    [InlineData("key", "set", "openai-like")]
    [InlineData("key", "set", "relay", "test-key-not-real-on-the-command-line")]
    public void TheKeyVerbTakesAnActionAndAProviderNeverTheKey(params string[] args)
    {
        Assert.Throws<CliArgumentException>(() => Run(args));
        Assert.Empty(keys.Values);
    }

    [Theory]
    [InlineData("relay", "test-key-not-real-on-the-command-line", "key set relay")]
    [InlineData("test-key-not-real-in-the-provider-slot", "extra", "key set <provider>")]
    public void AKeyTypedOnTheCommandLineIsNotSavedAndTheMessageSaysWhatToDo(string third, string fourth, string remedy)
    {
        var exception = Assert.Throws<CliArgumentException>(() => Run("key", "set", third, fourth));

        Assert.Contains("Nothing was saved", exception.Message, StringComparison.Ordinal);
        Assert.Contains(remedy, exception.Message, StringComparison.Ordinal);
        Assert.Contains("HistorySavePath", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("not-real", exception.Message, StringComparison.Ordinal);
        Assert.Empty(keys.Values);
    }
    [Fact]
    public void RemoveSaysWhatHappened()
    {
        keys.Values["relay"] = SavedKey;

        Assert.Contains("Removed the saved relay key", Run("key", "remove", "relay").Output, StringComparison.Ordinal);
        Assert.Contains("There was no saved relay key", Run("key", "remove", "relay").Output, StringComparison.Ordinal);
    }

    [Fact]
    public void StatusNamesTheSourceAndARunUsesTheSavedKey()
    {
        Enable();
        keys.Values["relay"] = SavedKey;

        var (_, output, _) = Run("status");

        Assert.Contains("present, from the Windows Credential Manager", output, StringComparison.Ordinal);
        Assert.DoesNotContain("A run would be refused now", output, StringComparison.Ordinal);
        Assert.DoesNotContain(SavedKey, output, StringComparison.Ordinal);
        using var opened = EvidenceStore.OpenReadOnly(store.Path);
        Assert.Null(AnalystCommand.Blocker(AnalystConfiguration.Read(new EvidenceSettings(opened)), Host()));
    }

    [Fact]
    public void ASavedKeyIsScrubbedFromMessagesLikeAnEnvironmentKey()
    {
        keys.Values["relay"] = SavedKey;
        var service = new AnalystService(Host(), store.Path);

        Assert.DoesNotContain(SavedKey, service.Redact("provider said: bad token " + SavedKey), StringComparison.Ordinal);
    }

    /// <summary>
    /// The one test that touches the real Windows Credential Manager, because it is the only check of the
    /// <c>CredWriteW</c>/<c>CredReadW</c>/<c>CredDeleteW</c> marshalling: the structure layout, the UTF-16 blob, the
    /// save date and "not found" (1168). It uses a throwaway provider name (<c>test-</c> plus 12 random hex digits),
    /// never <c>anthropic</c> or <c>relay</c>, and removes it afterwards, so it cannot read, replace or delete an
    /// operator's key. Window tests never reach this store: they inject a fake (see <c>AnalystKeySettingsTests</c>).
    /// </summary>
    [Fact]
    public void TheWindowsCredentialManagerKeepsAndRemovesAKeyUnderAThrowawayName()
    {
        var provider = "test-" + Guid.NewGuid().ToString("N")[..12];
        Assert.DoesNotContain(provider, AnalystSettings.Providers);
        var credentials = new WindowsCredentialStore();
        try
        {
            Assert.Null(credentials.Read(provider));
            Assert.Null(credentials.SavedAt(provider));
            credentials.Save(provider, SavedKey);
            Assert.Equal(SavedKey, credentials.Read(provider));
            Assert.NotNull(credentials.SavedAt(provider));
            Assert.True(credentials.Remove(provider));
            Assert.Null(credentials.Read(provider));
            Assert.False(credentials.Remove(provider));
        }
        finally
        {
            credentials.Remove(provider);
        }
    }
}
