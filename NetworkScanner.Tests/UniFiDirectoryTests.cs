using System.Net;
using System.Text;
using NetworkScanner.Services;
using Xunit;

namespace NetworkScanner.Tests;

public class UniFiDirectoryTests
{
    private sealed class Gateway(Func<string, string> reply) : HttpMessageHandler
    {
        public List<string> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Requests.Add($"{request.Method} {request.RequestUri!.PathAndQuery}");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(reply(request.RequestUri.PathAndQuery), Encoding.UTF8, "application/json")
            });
        }
    }

    [Fact]
    public async Task ReadsEveryPageAndCleansUpClients()
    {
        var gateway = new Gateway(path =>
            !path.Contains("/clients") ? """{"data":[{"id":"s1"}],"totalCount":1}"""
            : path.Contains("offset=0") ? """{"data":[{"ipAddress":"192.168.6.12","macAddress":"aa:bb:cc:dd:ee:01","name":"sensor"}],"totalCount":2}"""
            : """{"data":[{"ipAddress":"192.168.6.13","macAddress":"aa:bb:cc:dd:ee:02","name":"aa:bb:cc:dd:ee:02"}],"totalCount":2}""");
        using var http = new HttpClient(gateway) { BaseAddress = new Uri("https://gateway") };

        var clients = await UniFiDirectory.LoadAsync(http, default);

        Assert.Equal(new UniFiClient("AA-BB-CC-DD-EE-01", "sensor"), clients["192.168.6.12"]);
        Assert.Equal(new UniFiClient("AA-BB-CC-DD-EE-02", null), clients["192.168.6.13"]);
        Assert.All(gateway.Requests, r => Assert.StartsWith("GET /proxy/network/integration/v1/sites", r));
    }

    [Theory]
    [InlineData("192.168.2.1", "https://192.168.2.1/")]
    [InlineData(" https://unifi.example:8443/network ", "https://unifi.example:8443/")]
    [InlineData("http://192.168.2.1", null)]
    [InlineData("", null)]
    public void OnlyHttpsAddressesAreAccepted(string typed, string? expected) =>
        Assert.Equal(expected, UniFiDirectory.ParseAddress(typed)?.ToString());
}
