using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class PortProgressTests
{
    [Fact]
    public void ShowsCountsThatMoveLongBeforeThePercentDoes() =>
        Assert.Equal("Scanning ports: 500 of 1,100,000 (0.0%), 0 of 110 hosts done, 2 open ports",
            NetworkScannerService.DescribePortProgress(500, 1_100_000, 0, 110, 2, TimeSpan.FromSeconds(4)));

    [Fact]
    public void EstimatesTheTimeLeft() =>
        Assert.EndsWith(", 2 h 16 min left",
            NetworkScannerService.DescribePortProgress(8_000, 1_100_000, 0, 110, 0, TimeSpan.FromSeconds(60)));

    [Fact]
    public void SaysNamesAreLeftOnceThePortsAreDone() =>
        Assert.StartsWith("Looking up names (",
            NetworkScannerService.DescribePortProgress(10, 10, 1, 2, 0, TimeSpan.FromSeconds(30)));
}
