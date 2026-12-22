using NetworkScanner.Core;
using Xunit;

namespace NetworkScanner.Tests;

public class DeviceRowForMacTests
{
    private sealed record Row(string Mac, string Ip, bool Seen);

    private const string Mac = "02-14-31-92-00-63";

    private static Row? Find(string ip, params Row[] rows) =>
        DeviceIdentityHelper.FindRowForMac(rows, Mac, ip, r => r.Mac, r => r.Ip, r => r.Seen);

    [Fact]
    public void SecondAddressOfADeviceSeenThisScanGetsItsOwnRow() =>
        Assert.Null(Find("192.168.4.74", new Row(Mac, "192.168.2.21", true)));

    [Fact]
    public void DeviceThatChangedAddressKeepsItsRow()
    {
        var old = new Row(Mac, "192.168.2.21", false);
        Assert.Same(old, Find("192.168.2.99", old));
    }

    [Fact]
    public void RowAtTheSameAddressWins()
    {
        var other = new Row(Mac, "192.168.4.74", false);
        var same = new Row(Mac, "192.168.2.21", false);
        Assert.Same(same, Find("192.168.2.21", other, same));
    }
}
