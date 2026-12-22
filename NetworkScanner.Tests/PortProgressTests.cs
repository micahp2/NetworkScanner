using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class PortProgressTests
{
    [Fact]
    public void FormatsEachColumn()
    {
        var progress = new PortProgress(500, 1_100_000, 0, 110, 2, TimeSpan.FromSeconds(4));

        Assert.Equal("500 / 1,100,000", progress.PortsText);
        Assert.Equal("0.0%", progress.PercentText);
        Assert.Equal("0 / 110", progress.HostsText);
        Assert.Equal("-", progress.TimeLeftText);
    }

    [Fact]
    public void EstimatesTheTimeLeft() =>
        Assert.Equal("2 h 16 min", new PortProgress(8_000, 1_100_000, 0, 110, 0, TimeSpan.FromSeconds(60)).TimeLeftText);
}
