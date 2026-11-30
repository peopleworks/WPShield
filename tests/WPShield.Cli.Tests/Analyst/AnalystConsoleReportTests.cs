using System.Globalization;
using System.Text;
using Spectre.Console;
using WPShield.Analyst;
using WPShield.Evidence;

namespace WPShield.Cli.Tests.Analyst;

public sealed class AnalystConsoleReportTests : IDisposable
{
    private const string Source = """
        ## Respuesta corta
        [link=https://link.example]x[/] y [red]; corchete [.

        ## Hallazgos
        | Ajuste | Total |
        |---|---:|
        | defense.**allow** | 42 |
        ## Qué revisar
        1. Compruebe `defense.mode`.
        ## Cobertura
        - Una fuente no se pudo leer.
        """;

    private readonly EvidenceTestStore evidence = new();
    private static readonly DateTimeOffset Now = EvidenceTestStore.Now;

    public void Dispose() => evidence.Dispose();

    [Fact]
    public void ShowFormatsTheReportAndTreatsAllModelTextAsLiteralConsoleText()
    {
        var id = Save();
        using var output = new StringWriter();
        using var error = new StringWriter();
        var console = Terminal(output);

        Assert.Equal(0, AnalystCommand.Run(["show", id], output, error, Host(), CancellationToken.None, console));

        var text = output.ToString();
        Assert.Empty(error.ToString());
        Assert.Contains("Análisis de IA: opinión, no evidencia", text, StringComparison.Ordinal);
        Assert.Contains("Respuesta corta", text, StringComparison.Ordinal);
        Assert.DoesNotContain("## Respuesta corta", text, StringComparison.Ordinal);
        Assert.Contains("[link=https://link.example]x[/] y [red]; corchete [.", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b]8;", text, StringComparison.Ordinal);
        Assert.Contains("Ajuste", text, StringComparison.Ordinal);
        Assert.Contains("Total", text, StringComparison.Ordinal);
        Assert.Contains("42", text, StringComparison.Ordinal);
        Assert.DoesNotContain("|---|---:|", text, StringComparison.Ordinal);
        Assert.Contains("[puede aflojar la protección: compruébelo]", text, StringComparison.Ordinal);
        Assert.Contains("2 línea(s) de abajo", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RedirectedOrExplicitPlainOutputMatchesThePreviousRendererByteForByte(bool explicitPlain)
    {
        var id = Save();
        using var output = new StringWriter();
        using var error = new StringWriter();
        var baseline = """
            Análisis de IA: opinión, no evidencia
            #1 - pregunta - 2026-11-24 12:00 UTC
            Pregunta: ¿Qué se observó?
            Conversación #1, turno 1.
            Proveedor: simulated. Modelo pedido: fixture; contestó: ninguno.
            Estado: completed (end_turn). 0 tokens de entrada y 0 de salida (costo contado como cero). 1 llamadas a herramientas.

            1 línea(s) de abajo recomiendan aflojar la protección. Es justo lo que pediría un texto inyectado en la evidencia: compruébelas usted contra la evidencia y nunca las aplique desde este informe.

            ## Respuesta corta
            [link=https://link.example]x[/] y [red]; corchete [.

            ## Hallazgos
            | Ajuste | Total |
            |---|---:|
            | defense.**allow** | 42 |
            ## Qué revisar
            [puede aflojar la protección: compruébelo] 1. Compruebe `defense.mode`.
            ## Cobertura
            - Una fuente no se pudo leer.

            Llamadas a herramientas (solo lectura):
              1. coverage {"range":"24h"}
            """.ReplaceLineEndings(Environment.NewLine) + Environment.NewLine;

        string[] args = explicitPlain ? ["show", id, "--plain"] : ["show", id];
        var console = explicitPlain ? Terminal(output) : null;
        Assert.Equal(0, AnalystCommand.Run(args, output, error, Host(), CancellationToken.None, console));
        Assert.Empty(error.ToString());
        Assert.Equal(Encoding.UTF8.GetBytes(baseline), Encoding.UTF8.GetBytes(output.ToString()));
    }

    [Theory]
    [InlineData("ask", "What did the lab record?")]
    [InlineData("digest", null)]
    [InlineData("investigate", "203.0.113.7")]
    public void RunVerbsAlsoUseTheInjectedConsole(string verb, string? argument)
    {
        evidence.Covered(Now.AddHours(-24), Now);
        evidence.Setting(AnalystSettings.Provider, "\"anthropic\"");
        evidence.Setting(AnalystSettings.Enabled, "true");
        var provider = SimulatedProvider.Scripted(SimulatedProvider.Turn("end_turn", "## Short answer\nNothing was recorded."));
        using var output = new StringWriter();
        using var error = new StringWriter();
        string[] args = argument is null ? [verb] : [verb, argument];

        Assert.Equal(0, AnalystCommand.Run(args, output, error, Host(provider), CancellationToken.None, Terminal(output)));

        Assert.Empty(error.ToString());
        Assert.Contains("Short answer", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("## Short answer", output.ToString(), StringComparison.Ordinal);
    }

    private string Save()
    {
        evidence.Covered(Now.AddHours(-24), Now);
        using var reports = AnalystReportStore.Open(AnalystReportStore.PathBeside(evidence.Path));
        var id = reports.Begin(new(Now, "simulated", false, "fixture", AnalystRole.Ask, null, "¿Qué se observó?", "es"));
        reports.AddToolCall(id, 1, "coverage", """{"range":"24h"}""", isError: false);
        reports.Finish(id, new(Now, ReportStatus.Completed, "end_turn", Text: Source));
        return id.ToString(CultureInfo.InvariantCulture);
    }

    private AnalystHost Host(SimulatedProvider? provider = null) =>
        new(evidence.Path, () => true, name => name == "ANTHROPIC_API_KEY" ? "test-key-not-real" : null, _ => false,
            new FixedClock(Now), (_, _) => provider ?? throw new InvalidOperationException("No provider in this test."));

    private static IAnsiConsole Terminal(TextWriter writer)
    {
        var console = AnsiConsole.Create(new AnsiConsoleSettings
        {
            Ansi = AnsiSupport.Yes,
            ColorSystem = ColorSystemSupport.Standard,
            Out = new AnsiConsoleOutput(writer)
        });
        console.Profile.Width = 140;
        return console;
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
