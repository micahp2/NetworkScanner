using FluentAssertions;
using NetworkScanner.Common;
using Xunit;

namespace NetworkScanner.Tests;

public class ColumnDropTests
{
    // Midpoints: 30, 260, 470.
    private static readonly double[] Widths = { 60, 400, 20 };

    [Theory]
    [InlineData(0, 10, 0)]
    [InlineData(0, 259, 0)]
    [InlineData(0, 261, 1)]
    [InlineData(0, 471, 2)]
    [InlineData(2, 29, 0)]
    [InlineData(2, 31, 1)]
    [InlineData(1, 100, 1)]
    public void DropsWhereThePointerIs(int from, double pointerX, int expected) =>
        ColumnDrop.TargetIndex(Widths, from, pointerX).Should().Be(expected);
}
