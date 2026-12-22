using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class OuiTableTests
{
    [Theory]
    [InlineData("28-70-4E-DD-B3-E5", "Ubiquiti")]
    [InlineData("dc:a6:32:1b:21:8c", "Raspberry Pi")]
    public void FindsTheManufacturer(string mac, string expected) =>
        Assert.Contains(expected, OuiTable.Lookup(mac));

    [Fact]
    public void SmallBlockIsNotReportedAsItsParent()
    {
        var name = OuiTable.Lookup("8C-1F-64-9A-C9-54");
        Assert.NotNull(name);
        Assert.DoesNotContain("IEEE", name);
    }

    [Theory]
    [InlineData("02-14-31-92-00-63", OuiTable.LocallyAssigned)]
    [InlineData("", null)]
    [InlineData("28-70-4E", null)]
    public void HandlesAddressesWithoutAManufacturer(string mac, string? expected) =>
        Assert.Equal(expected, OuiTable.Lookup(mac));
}
