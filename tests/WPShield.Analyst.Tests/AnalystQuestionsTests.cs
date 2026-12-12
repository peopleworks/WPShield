namespace WPShield.Analyst.Tests;

public sealed class AnalystQuestionsTests
{
    [Fact]
    public void TheCatalogComposesEveryQuestionInBothLanguages()
    {
        Assert.Equal(["digest", "who-concentrates", "investigate-target", "attacked-sites", "site-attacks", "what-to-block", "web-block", "host-health", "blind-spots", "decisions-review", "free"],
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

    [Theory]
    [InlineData("digest", "90d", "", "")]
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
