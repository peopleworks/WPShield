using WPShield.Evidence;

namespace WPShield.Analyst.Tests;

public sealed class AnalystQuestionsTests
{
    [Fact]
    public void TheCatalogComposesEveryQuestionInBothLanguages()
    {
        Assert.Equal(["daily", "digest", "compare-periods", "who-concentrates", "investigate-target", "attacked-sites", "site-attacks", "failing-routes", "what-to-block", "web-block", "host-health", "blind-spots", "decisions-review", "free"],
            AnalystQuestions.Catalog.Select(template => template.Id));
        foreach (var template in AnalystQuestions.Catalog)
        {
            Assert.NotEmpty(template.TitleEn);
            Assert.NotEmpty(template.TitleEs);
            Assert.NotEqual(template.TitleEn, template.TitleEs);
            var input = new AnalystQuestionInput("7d", "2001:0DB8::/64", "0042", "What changed?");
            foreach (var spanish in new[] { false, true })
            {
                var question = Assert.IsType<AnalystQuestion>(template.Compose(input, spanish));
                Assert.Equal(template.Role, question.Role);
                Assert.DoesNotContain("{", question.Text, StringComparison.Ordinal);
                Assert.NotEmpty(question.Text);
                if (template.Parameters.HasFlag(QuestionParameter.Range))
                    Assert.Contains("7d", question.Text, StringComparison.Ordinal);
                if (template.Parameters.HasFlag(QuestionParameter.Target))
                    Assert.Contains("2001:db8::/64", question.Text, StringComparison.Ordinal);
                if (template.Parameters.HasFlag(QuestionParameter.SiteId))
                    Assert.Contains("42", question.Text, StringComparison.Ordinal);
            }
        }
    }

    /// <summary>It asks for one fixed day and nothing else, so a day can be compared with another.</summary>
    [Fact]
    public void TheDailyReviewAlwaysLooksAtOneDay()
    {
        var daily = Assert.Single(AnalystQuestions.Catalog, template => template.Id == AnalystQuestions.DailyId);

        Assert.Equal(new(AnalystRole.Daily, "24h", "Write the daily review for the last 24 hours."), daily.Compose(new(null, "", "", ""), spanish: false));
        Assert.Equal("It is 2026-12-12T08:00:00Z. Write the daily review for the last 24h.",
            AnalystPrompts.FirstMessage(AnalystRole.Daily, "24h", null, new(2026, 12, 12, 8, 0, 0, TimeSpan.Zero)));
    }

    /// <summary>Its readings must fit the default limit with one call unused, or WPShield would mark every daily review as partial.</summary>
    [Theory]
    [InlineData(false, "CRITICAL", "UNKNOWN", "Signs of a break-in; Remote Desktop and SQL Server; Web sites; Your blocks; Open ports; IIS and Windows settings; Health and updates; What WPShield recorded")]
    [InlineData(true, "CRÍTICO", "SIN DATOS", "Señales de intrusión; Escritorio remoto y SQL Server; Sitios web; Tus bloqueos; Puertos abiertos; Configuración de IIS y Windows; Salud y actualizaciones; Lo que WPShield registró")]
    public void TheDailyReviewFixesItsReadingsAreasAndStates(bool spanish, string critical, string unknown, string areas)
    {
        var prompt = AnalystPrompts.System(AnalystRole.Daily, spanish, AnalystSettings.DefaultMaxToolCalls);

        Assert.Contains(areas, prompt, StringComparison.Ordinal);
        Assert.Contains($"- {critical}: ", prompt, StringComparison.Ordinal);
        Assert.Contains($"How many attacks there were is never {critical} by itself", prompt, StringComparison.Ordinal);
        Assert.Contains($"- {unknown}: it was not read, or the reading is stale", prompt, StringComparison.Ordinal);
        Assert.Contains("Make these 9 calls first, together in one round when you can: coverage (24h), web_summary (24h, every site), host_inventory (all), ", prompt, StringComparison.Ordinal);
        Assert.Contains("at most 2 closer looks", prompt, StringComparison.Ordinal);
        Assert.Contains($"A withheld name is not {unknown}", prompt, StringComparison.Ordinal);
        // ADR 0013, amendment 3: a Remote Desktop logon after many failures means somebody may be inside.
        Assert.Contains("a new administrator account, a Remote Desktop logon whose after_failures is true)", prompt, StringComparison.Ordinal);
        Assert.True(AnalystPrompts.DailyPlan.Count + AnalystPrompts.DailyCloserLooks < AnalystSettings.DefaultMaxToolCalls);
        Assert.DoesNotContain("daily review", AnalystPrompts.System(AnalystRole.Digest, spanish, AnalystSettings.DefaultMaxToolCalls), StringComparison.Ordinal);
    }

    /// <summary>
    /// The operator asks it in their own words as often as with the guided question, so every role gets the rule: the window
    /// of the same length just before, compared only where both were recorded (ADR 0010, amendment 16).
    /// </summary>
    [Theory]
    [InlineData(false, "Findings", "the 7d just before it")]
    [InlineData(true, "Hallazgos", "las 7d anteriores")]
    public void EveryRoleComparesAPeriodOnlyWithTheOneJustBeforeIt(bool spanish, string findings, string window)
    {
        foreach (var role in Enum.GetValues<AnalystRole>())
        {
            var prompt = AnalystPrompts.System(role, spanish, AnalystSettings.DefaultMaxToolCalls);
            Assert.Contains("web_summary gives that window under previous_period, with its own coverage.", prompt, StringComparison.Ordinal);
            Assert.Contains("call attacks_summary for the range and again with from and to set to the window before", prompt, StringComparison.Ordinal);
            Assert.Contains("A gap in either period makes that change unknown, never an improvement", prompt, StringComparison.Ordinal);
            Assert.Contains($"In {findings}, give both numbers and the change in a table.", prompt, StringComparison.Ordinal);
        }
        Assert.Contains("(web_summary gives it under previous_period; for failed logons, use explicit from and to times)",
            AnalystPrompts.System(AnalystRole.Digest, spanish, AnalystSettings.DefaultMaxToolCalls), StringComparison.Ordinal);
        // Its web_summary reading already carries the day before: no extra call, and the web is no longer "not comparable".
        Assert.Contains("It says nothing about the web: for that, web_summary's previous_period is the day before, with its own coverage.",
            AnalystPrompts.System(AnalystRole.Daily, spanish, AnalystSettings.DefaultMaxToolCalls), StringComparison.Ordinal);

        var compare = Assert.Single(AnalystQuestions.Catalog, template => template.Id == "compare-periods");
        var question = Assert.IsType<AnalystQuestion>(compare.Compose(new("7d", "", "", ""), spanish));
        Assert.Equal(AnalystRole.Ask, question.Role);
        Assert.Null(question.Subject);
        Assert.Contains(window, question.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("digest", "90d", "", "")]
    [InlineData("compare-periods", "90d", "", "")]
    [InlineData("investigate-target", "", "203.0.113.1/24", "")]
    [InlineData("investigate-target", "", "203.0.113.0/25", "")]
    [InlineData("investigate-target", "", "2001:db8::/32", "")]
    [InlineData("site-attacks", "7d", "", "shop.example")]
    [InlineData("site-attacks", "7d", "", "0")]
    public void AnUnparsedTemplateParameterCannotBecomeAQuestion(string id, string range, string target, string site)
    {
        var template = Assert.Single(AnalystQuestions.Catalog, candidate => candidate.Id == id);
        Assert.Null(template.Compose(new(range, target, site, ""), spanish: false));
    }
}
