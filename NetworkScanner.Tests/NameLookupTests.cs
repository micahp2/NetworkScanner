using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class NameLookupTests
{
    private static Func<string, Task<string>> After(int ms) => async _ =>
    {
        await Task.Delay(ms);
        return "host.example";
    };

    [Fact]
    public async Task HostsWaitingForATurnKeepTheirFullTimeLimit()
    {
        using var gate = new SemaphoreSlim(1);
        var names = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
            NetworkScannerService.LookupNameAsync("10.0.0.1", After(200), gate, TimeSpan.FromMilliseconds(600), default)));

        Assert.All(names, n => Assert.Equal("host.example", n));
    }

    [Fact]
    public async Task LookupOverTheLimitGivesNoName()
    {
        using var gate = new SemaphoreSlim(1);
        Assert.Null(await NetworkScannerService.LookupNameAsync(
            "10.0.0.1", After(2000), gate, TimeSpan.FromMilliseconds(50), default));
    }
}
