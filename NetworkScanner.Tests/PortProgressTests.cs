using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class PortProgressTests
{
    [Fact]
    public void FormatsEachColumn()
    {
        var progress = new PortProgress(500, 1_100_000, 0, 110, 2, null);

        Assert.Equal("500 / 1,100,000", progress.PortsText);
        Assert.Equal("0.0%", progress.PercentText);
        Assert.Equal("0 / 110", progress.HostsText);
        Assert.Equal("-", progress.TimeLeftText);
        Assert.Equal("2 h 16 min", (progress with { TimeLeft = TimeSpan.FromSeconds(8190) }).TimeLeftText);
    }

    [Theory]
    [InlineData(4_000)]
    [InlineData(40_000)]
    public void CountsDownSteadilyWhenPortsFinishInBursts(long total)
    {
        // 200 connections time out together every 1.5 s.
        var estimator = new TimeLeftEstimator();
        var trueFinish = total / 200 * 1.5;
        double? previous = null;

        for (var now = 0.5; now < trueFinish; now += 0.5)
        {
            var left = estimator.Update((long)(now / 1.5) * 200, total, TimeSpan.FromSeconds(now))?.TotalSeconds;


            if (left is null) continue;
            if (previous is double before) Assert.True(left <= before, $"rose from {before} to {left} at {now}s");
            Assert.InRange(left.Value, (trueFinish - now) * 0.7, ((trueFinish - now) * 1.3) + 5);
            previous = left;
        }

        Assert.NotNull(previous);
    }
}
