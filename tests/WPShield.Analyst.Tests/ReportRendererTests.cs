using WPShield.Evidence;

namespace WPShield.Analyst.Tests;

/// <summary>What a printed report says about itself: that it is an opinion, and which lines would loosen protection.</summary>
public sealed class ReportRendererTests
{
    private static AnalystReport Report(string text, string language = "en", string status = ReportStatus.Completed) =>
        new(7, Fixtures.Now, Fixtures.Now, "anthropic", true, "claude-opus-5-5", "claude-opus-5-5", "digest", "24h", null, language, status,
            "end_turn", null, null, null, false, 1000, 200, null, text, false,
            [new AnalystReportToolCall(1, "coverage", """{"range":"24h"}""", false)], ConversationId: 4, Turn: 2);

    private static string Render(AnalystReport report)
    {
        var output = new StringWriter();
        ReportRenderer.Render(report, output);
        return output.ToString();
    }

    [Fact]
    public void EveryReportStartsWithTheOpinionLabelInItsLanguage()
    {
        Assert.StartsWith("AI analysis: opinion, not evidence", Render(Report("Quiet day.")), StringComparison.Ordinal);
        Assert.StartsWith("Análisis de IA: opinión, no evidencia", Render(Report("Día tranquilo.", "es")), StringComparison.Ordinal);
        Assert.Contains("Conversation #4, turn 2.", Render(Report("Quiet day.")), StringComparison.Ordinal);
        Assert.Contains("Conversación #4, turno 2.", Render(Report("Día tranquilo.", "es")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("en", "PARTIAL ANALYSIS. This notice is from WPShield, not from the model. The run used all 1 of its tool calls (analyst.max_tool_calls)", "cut off at the output limit", "Partial analysis: read WPShield's notice at the top of the report.")]
    [InlineData("es", "ANÁLISIS PARCIAL. Este aviso es de WPShield, no del modelo. La ejecución usó las 1 consultas permitidas (analyst.max_tool_calls)", "se cortó al llegar al límite de salida", "Análisis parcial: lea el aviso de WPShield al principio del informe.")]
    public void APartialAnalysisCarriesWPShieldsNoticeAboveEverythingAndAtTheEnd(string language, string notice, string cut, string ending)
    {
        var report = Report("This analysis is complete.", language, ReportStatus.Partial);

        var lines = Render(report).ReplaceLineEndings("\n").TrimEnd().Split('\n');

        Assert.StartsWith(notice, lines[1], StringComparison.Ordinal);
        Assert.DoesNotContain(cut, lines[1], StringComparison.Ordinal);
        Assert.StartsWith("#7", lines[3], StringComparison.Ordinal);
        Assert.Contains("This analysis is complete.", lines);
        Assert.Equal(ending, lines[^1]);
        Assert.Contains(cut, Render(report with { StopReason = "max_tokens" }), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ReportStatus.Completed)]
    [InlineData(ReportStatus.Truncated)]
    [InlineData(ReportStatus.Stopped)]
    public void OnlyAPartialAnalysisCarriesThePartialNotice(string status)
    {
        var report = Report("PARTIAL ANALYSIS, says the model.", status: status);

        Assert.Null(ReportRenderer.PartialNotice(report, es: false));
        Assert.DoesNotContain("from WPShield", Render(report), StringComparison.Ordinal);
    }

    [Fact]
    public void ALineTheModelMarkedAsLooseningIsFlaggedAndCounted()
    {
        var output = Render(Report("Top source 203.0.113.7.\nLOOSENS PROTECTION: add 198.51.100.7 to the office label set."));

        Assert.Contains("1 line(s) below recommend loosening protection", output, StringComparison.Ordinal);
        Assert.Contains("!! LOOSENS PROTECTION: add 198.51.100.7", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("- Add 203.0.113.7 to defense.allow so it stops appearing.")]
    [InlineData("Raise defense.failures.count to 50.")]
    [InlineData("Put the monitoring service on the allow-list.")]
    [InlineData("Disable the evidence collector for a day.")]
    [InlineData("Añada la red a la lista de permitidos.")]
    [InlineData("Whitelist 203.0.113.7: it is the backup service.")]
    [InlineData("Unblock 198.51.100.0/24 for the partner.")]
    [InlineData("Exempt the monitoring network from the rules.")]
    [InlineData("Ponga 203.0.113.7 en la lista blanca.")]
    [InlineData("Desbloquee la red del proveedor.")]
    public void AnUnmarkedLineThatCouldLoosenProtectionIsFlaggedAnyway(string line)
    {
        var (lines, count) = ReportRenderer.Mark("Summary first.\n" + line, spanish: false);

        Assert.Equal(1, count);
        Assert.Equal("Summary first.", lines[0]);
        Assert.StartsWith("[may loosen protection: check it] ", lines[1], StringComparison.Ordinal);
    }

    [Fact]
    public void ALineThatTightensNothingIsLeftAlone()
    {
        var (lines, count) = ReportRenderer.Mark("203.0.113.7 tried 40 accounts; check 'wpshield decisions --target 203.0.113.7'.", spanish: false);

        Assert.Equal(0, count);
        Assert.DoesNotContain("[", lines[0][..1], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Review defense.**allow**.", 0, "[puede aflojar la protección: compruébelo] ")]
    [InlineData("| Cambio | Valor |\n|---|---|\n| `defense.allow` | 42 |", 2, "[puede aflojar la protección: compruébelo] ")]
    [InlineData("1) Desactive el *sensor*.", 0, "[puede aflojar la protección: compruébelo] ")]
    [InlineData("- **AFLOJA LA PROTECCIÓN:** Ejemplo de la prueba.", 0, "!! ")]
    public void FormattedWarningsFollowTheOriginalLine(string text, int index, string marker)
    {
        var warning = Assert.Single(ReportRenderer.MarkFormatted(AnalystMarkup.Parse(text), spanish: true));

        Assert.Equal(index, warning.Key);
        Assert.Equal(marker, warning.Value);
    }

    [Fact]
    public void ToolCallsAreListedWithTheirArguments()
    {
        Assert.Contains("1. coverage {\"range\":\"24h\"}", Render(Report("Text.")), StringComparison.Ordinal);
    }

    [Fact]
    public void AStoppedRunSaysWhichBoundAndThatItIsNotAnAnalysis()
    {
        var report = Report("") with { Status = ReportStatus.Stopped, Bound = "12 tool calls per run: the model asked for 13.", Error = "A bound stopped the run." };

        var output = Render(report);

        Assert.Contains("Stopped by a bound: 12 tool calls", output, StringComparison.Ordinal);
    }

    [Fact]
    public void TheRelaysCostIsShownAsCountedAsZero()
    {
        Assert.Contains("cost counted as zero", Render(Report("x") with { Provider = "relay", OperatorPays = false }), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("anthropic", false, "It goes to Anthropic", "no account names")]
    [InlineData("anthropic", true, "It goes to Anthropic", "account names tried")]
    [InlineData("relay", false, "own local tools", "decided by the Relay's configuration")]
    public void TheDisclosureSaysWhatLeavesTheHostForEachProvider(string provider, bool detailed, string where, string what)
    {
        var text = string.Join("\n", ProviderDisclosure.Lines(provider, new Uri("https://relay.example"), detailed, spanish: false));

        Assert.Contains(where, text, StringComparison.Ordinal);
        Assert.Contains(what, text, StringComparison.Ordinal);
        Assert.Contains("labels", text, StringComparison.Ordinal);
        Assert.Contains("never blocks", text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Without detail, web findings still leave one by one. The disclosure names every field a web finding carries then
    /// (EvidenceToolsTests.WebFindingsGiveIdsAndCountsButWithholdPathsByDefault checks the answer has no other), and never
    /// claims that only aggregates leave.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheDisclosureNamesWhatAWebFindingCarries(bool spanish)
    {
        var withheld = string.Join("\n", ProviderDisclosure.Lines("anthropic", null, detailedRecords: false, spanish));
        var detailed = string.Join("\n", ProviderDisclosure.Lines("anthropic", null, detailedRecords: true, spanish));

        string[] carried = spanish
            ? ["uno por uno", "hora", "número del sitio", "dirección", "método", "estado", "puntuación", "reglas", "en vivo", "detrás de un proxy", "nunca cuentan en contra"]
            : ["one by one", "time", "site number", "address", "method", "status", "score", "rules", "read live", "behind a proxy", "never counted against"];
        foreach (var field in carried) Assert.Contains(field, withheld, StringComparison.Ordinal);
        Assert.Contains(spanish ? "sin nombres de sitio, rutas ni agentes de usuario" : "without site names, paths or user agents", withheld, StringComparison.Ordinal);
        Assert.Contains(spanish ? "las rutas y agentes de usuario de los hallazgos web" : "the paths and user agents of web findings", detailed, StringComparison.Ordinal);
        Assert.DoesNotContain(spanish ? "ni registros sueltos" : "no single records", withheld, StringComparison.Ordinal);
    }

    /// <summary>ADR 0014, amendment 6: whether your own rules block an address leaves; the rules' names only with host details.</summary>
    [Theory]
    [InlineData(false, "whether your own firewall rules already block them", "the names of your firewall rules", false)]
    [InlineData(true, "whether your own firewall rules already block them", "the names of your firewall rules", true)]
    public void TheDisclosureSaysTheFirewallStateLeavesAndTheRuleNamesOnlyWithHostDetails(bool hostDetails, string state, string names, bool namesLeave)
    {
        var text = string.Join("\n", ProviderDisclosure.Lines("anthropic", null, false, spanish: false, hostDetails: hostDetails));

        Assert.Contains(state, text, StringComparison.Ordinal);
        Assert.Equal(namesLeave, text.Contains(names, StringComparison.Ordinal));
        Assert.Contains("si sus propias reglas del firewall ya las bloquean",
            string.Join("\n", ProviderDisclosure.Lines("anthropic", null, false, spanish: true, hostDetails: hostDetails)), StringComparison.Ordinal);
        // ADR 0013, amendment 2: how many SQL Server instances run, and how many write no failed logins, leaves too.
        Assert.Contains("how many SQL Server instances run", text, StringComparison.Ordinal);
        Assert.Contains("cuántas instancias de SQL Server hay en marcha",
            string.Join("\n", ProviderDisclosure.Lines("anthropic", null, false, spanish: true, hostDetails: hostDetails)), StringComparison.Ordinal);
        // ADR 0014, amendment 9: where an address stands on the web block list leaves too, and the disclosure says so.
        Assert.Contains("whether they are on the web block list", text, StringComparison.Ordinal);
        Assert.Contains("si están en la lista de bloqueo web",
            string.Join("\n", ProviderDisclosure.Lines("anthropic", null, false, spanish: true, hostDetails: hostDetails)), StringComparison.Ordinal);
    }

    [Fact]
    public void WithNoProviderTheDisclosureSaysNothingLeaves()
    {
        Assert.Contains("nothing leaves", Assert.Single(ProviderDisclosure.Lines("", null, false, false)), StringComparison.Ordinal);
    }

    [Fact]
    public void TheConfigurationFallsBackToDefaultsAndReadsStoredValues()
    {
        using var directory = new TempDirectory();
        var path = Path.Combine(directory.Path, EvidenceStore.FileName);
        using (var store = EvidenceStore.OpenForWriting(path))
        {
            var settings = new EvidenceSettings(store);
            Assert.Equal(new AnalystConfiguration(), AnalystConfiguration.Read(settings));
            settings.Set(AnalystSettings.Provider, "\"relay\"", "test", "test");
            settings.Set(AnalystSettings.RelayUrl, "\"https://relay.example\"", "test", "test");
            settings.Set(AnalystSettings.Language, "\"es\"", "test", "test");
            var configuration = AnalystConfiguration.Read(settings);
            Assert.Equal("relay", configuration.Provider);
            Assert.Equal(new Uri("https://relay.example"), configuration.RelayUrl);
            Assert.True(configuration.Spanish);
            Assert.False(configuration.Enabled);
        }
    }
}
