using System.Net;
using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

/// <summary>Runs only when SNMP_TEST_AGENT (ip:port, community "public") names a real agent.</summary>
public class RouterArpTableTests
{
    [Fact]
    public async Task SilentRouterIsReportedInsteadOfHanging()
    {
        // A socket that receives the requests and never replies.
        using var silent = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, 0));

        await Assert.ThrowsAsync<TimeoutException>(() =>
            RouterArpTable.LoadAsync((IPEndPoint)silent.Client.LocalEndPoint!, "public", default));
    }

    [Fact]
    public async Task ReadsAddressesFromAnAgent()
    {
        var agent = Environment.GetEnvironmentVariable("SNMP_TEST_AGENT");
        if (string.IsNullOrEmpty(agent)) return;

        var table = await RouterArpTable.LoadAsync(IPEndPoint.Parse(agent), "public", default);

        Assert.NotEmpty(table);
        foreach (var kv in table) Console.WriteLine($"SNMP {kv.Key} {kv.Value}");
        var expected = Environment.GetEnvironmentVariable("SNMP_TEST_EXPECT"); // "ip=MAC,ip=MAC"
        foreach (var pair in (expected ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries))
            Assert.Equal(pair.Split('=')[1], table[pair.Split('=')[0]]);
    }
}
