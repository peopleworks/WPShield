using Xunit;
using static WPShield.Desktop.AnswerTableLayout;

namespace WPShield.Desktop.Tests;

/// <summary>
/// How an answer's table shares its width. The case that started it: an eight-column table whose last column, the
/// longest, was left with 4% of the width and broke its text at every letter.
/// </summary>
public sealed class AnswerTableLayoutTests
{
    /// <summary>
    /// Roughly an eight-column table of failed-logon sources: address, network, three counts, two times, and a
    /// decision of up to two sentences. Pixels at the desktop's 14-point font.
    /// </summary>
    private static readonly Need[] Sources =
    [
        new(113, 113, 113), new(121, 121, 121), new(78, 78, 50), new(103, 103, 34),
        new(79, 79, 34), new(170, 170, 170), new(170, 170, 170), new(115, 470, 100)
    ];

    [Fact]
    public void ATableThatFitsIsDrawnAtItsNaturalWidth()
    {
        var widths = Widths(Sources, 1500);

        Assert.Equal(Sources.Select(column => column.Preferred), widths);
    }

    /// <summary>The regression: the longest column gets the room, and no column gets less than its longest word.</summary>
    [Fact]
    public void ATableThatDoesNotFitGivesEveryWordItsRoomAndTheRestToTheLongestText()
    {
        var widths = Widths(Sources, 1100);

        Assert.Equal(1100, widths.Sum(), 6);
        for (var i = 0; i < Sources.Length; i++) Assert.True(widths[i] >= Sources[i].Minimum, $"column {i}: {widths[i]}");
        // Only the decision is longer than its longest word, so all the room left goes to it.
        Assert.Equal(Sources[..7].Select(column => column.Minimum), widths[..7]);
        Assert.Equal(1100 - Sources[..7].Sum(column => column.Minimum), widths[7], 6);
    }

    [Fact]
    public void WithoutRoomForEveryWordTheHeadersBreakBeforeTheData()
    {
        var available = Sources.Sum(column => column.BodyMinimum) + 20;

        var widths = Widths(Sources, available);

        Assert.Equal(available, widths.Sum(), 6);
        for (var i = 0; i < Sources.Length; i++) Assert.True(widths[i] >= Sources[i].BodyMinimum, $"column {i}: {widths[i]}");
    }

    [Fact]
    public void WithoutRoomEvenForTheDataEveryColumnScalesDownAndNoneDisappears()
    {
        var widths = Widths(Sources, 400);

        Assert.Equal(400, widths.Sum(), 6);
        Assert.All(widths, width => Assert.True(width > 15, $"{width}"));
    }

    [Fact]
    public void NoWidthIsNegativeOrNotANumber()
    {
        Assert.All(Widths(Sources, 0), width => Assert.Equal(0, width));
        Assert.All(Widths([new(17, 17, 17), new(17, 17, 17)], 20), width => Assert.True(double.IsFinite(width) && width >= 0));
        Assert.Equal([17, 17], Widths([new(17, 17, 17), new(17, 17, 17)], 34));
    }
}
