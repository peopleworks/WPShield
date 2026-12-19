using WPShield.Abstractions;
using Xunit;

namespace WPShield.WebEvidence.Tests;

/// <summary>What of a path may be kept for an ordinary visitor's failing request (ADR 0011, amendment 3).</summary>
public sealed class RoutePatternTests
{
    private static string Of(string path) => RoutePattern.Of(NormalizedRequestPath.Create(path).Literal.Segments);

    [Theory]
    [InlineData("/", "/")]
    [InlineData("/orders/8123/lines", "/orders/{n}/lines")]
    [InlineData("/wp-content/plugins/contact-form/includes/file.php", "/wp-content/plugins/contact-form/includes/file.php")]
    [InlineData("/wp-json/wp/v2/posts", "/wp-json/wp/v2/posts")]
    [InlineData("/Reports/Order_Details.aspx", "/reports/order_details.aspx")]
    [InlineData("/.env", "/.env")]
    [InlineData("/css/bootstrap-v5.css", "/css/bootstrap-v5.css")]
    [InlineData("/css/site-v5.css", "/css/site-v5.css")]
    // The stated limit: a name, or a code of letters that can be pronounced, reads like a word (ADR 0011, amendment 3).
    [InlineData("/author/maria", "/author/maria")]
    [InlineData("/invite/akubezoqi", "/invite/akubezoqi")]
    [InlineData("/categoría/niños", "/categoría/niños")]
    public void ARouteKeepsItsWordsAndLosesItsNumbers(string path, string expected) => Assert.Equal(expected, Of(path));

    [Theory]
    [InlineData("/reset/6f9619ff-8b86-d011-b42d-00c04fc964ff", "/reset/{id}")]
    [InlineData("/reset/a7F3k9Qz2LmX8v", "/reset/{id}")]
    [InlineData("/reset/qwrtplkjhgfdszxcvbnm", "/reset/{id}")]
    [InlineData("/reset/zqxkvbnt", "/reset/{id}")]
    [InlineData("/unsubscribe/maria@mail.example", "/unsubscribe/{id}")]
    [InlineData("/invoices/invoice-2026-00412.pdf", "/invoices/{id}.pdf")]
    [InlineData("/users/user42", "/users/{id}")]
    [InlineData("/coupon/ab12-cd34-ef56", "/coupon/{id}")]
    [InlineData("/license/abc1.de2", "/license/{id}")]
    [InlineData("/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmN", "/t/{id}")]
    [InlineData("/app/(S(lit3py55t21z5v55vlm25s55))/page.aspx", "/app/{id}/page.aspx")]
    [InlineData("/call/+34-600-123-456", "/call/{id}")]
    [InlineData("/x/%7Bid%7D", "/x/{id}")]
    public void AnythingThatDoesNotReadLikeAWordIsReplaced(string path, string expected) => Assert.Equal(expected, Of(path));

    [Fact]
    public void TheDepthIsBounded()
    {
        var route = Of("/" + string.Join('/', Enumerable.Repeat("abcdefghi", 40)));
        Assert.EndsWith("/{more}", route, StringComparison.Ordinal);
        Assert.Equal(RoutePattern.MaxSegments + 2, route.Split('/').Length);
    }
}
