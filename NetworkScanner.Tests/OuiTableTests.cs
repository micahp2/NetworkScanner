using System.Net;
using System.Text;
using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class OuiTableTests
{
    /// <summary>Serves a small registry, or one row when <paramref name="partial"/>.</summary>
    private sealed class Registry(bool partial) : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests++;
            var csv = new StringBuilder("Registry,Assignment,Organization Name,Organization Address\r\n");
            csv.Append("MA-L,AABBCC,\"Acme, \"\"Widgets\"\" Ltd\",\"1 Road\r\nTown\"\r\n");
            for (var i = 0; !partial && i < 31_000; i++) csv.Append($"MA-L,{0x100000 + i:X6},Maker {i},Somewhere\r\n");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(csv.ToString()) });
        }
    }

    [Fact]
    public async Task DownloadsOnceAMonthAndRejectsPartialData()
    {
        var folder = Directory.CreateTempSubdirectory();
        var previous = OuiTable.DownloadedPath;
        OuiTable.DownloadedPath = Path.Combine(folder.FullName, "oui.tsv.gz");
        try
        {
            using var partial = new HttpClient(new Registry(partial: true));
            Assert.False(await OuiTable.UpdateAsync(partial));
            Assert.False(File.Exists(OuiTable.DownloadedPath));

            var registry = new Registry(partial: false);
            using var good = new HttpClient(registry);
            Assert.True(await OuiTable.UpdateAsync(good));
            Assert.Equal("Acme, \"Widgets\" Ltd", OuiTable.Lookup("AA-BB-CC-00-00-01"));
            // The bundled entries are still there.
            Assert.Contains("Ubiquiti", OuiTable.Lookup("28-70-4E-DD-B3-E5"));

            Assert.False(await OuiTable.UpdateAsync(good));
            Assert.Equal(3, registry.Requests);

            File.SetLastWriteTimeUtc(OuiTable.DownloadedPath, DateTime.UtcNow.AddDays(-31));
            Assert.True(await OuiTable.UpdateAsync(good));
        }
        finally
        {
            OuiTable.DownloadedPath = previous;
        }
    }

    /// <summary>Against the real IEEE server, only when OUI_LIVE_TEST is set.</summary>
    [Fact]
    public async Task DownloadsTheRealRegistry()
    {
        if (Environment.GetEnvironmentVariable("OUI_LIVE_TEST") is null) return;

        var previous = OuiTable.DownloadedPath;
        OuiTable.DownloadedPath = Path.Combine(Directory.CreateTempSubdirectory().FullName, "oui.tsv.gz");
        try
        {
            Assert.True(await OuiTable.UpdateAsync());
            Assert.Contains("Ubiquiti", OuiTable.Lookup("28-70-4E-DD-B3-E5"));
        }
        finally
        {
            OuiTable.DownloadedPath = previous;
        }
    }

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
