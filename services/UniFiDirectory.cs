namespace NetworkScanner.Services;

using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text.Json;
using NetworkScanner.Core;

/// <summary>What the UniFi gateway knows about a connected client.</summary>
public sealed record UniFiClient(string? Mac, string? Name);

/// <summary>
/// Reads connected clients from a UniFi gateway's local Network API, which knows MAC addresses
/// and names on subnets this PC cannot reach with ARP. Only GET requests are sent: a local API
/// key has the rights of the admin who created it.
/// </summary>
public static class UniFiDirectory
{
    private const int PageSize = 200;

    /// <summary>The https base address for what the user typed, or null if it is not usable.</summary>
    public static Uri? ParseAddress(string? address)
    {
        var text = (address ?? string.Empty).Trim();
        if (text.Length == 0) return null;
        if (!text.Contains("://")) text = "https://" + text;

        // The key must never travel unencrypted.
        return Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
            ? new Uri(uri.GetLeftPart(UriPartial.Authority))
            : null;
    }

    /// <summary>
    /// A client that accepts certificates Windows trusts, or the one the user approved
    /// (gateways normally use a self-signed certificate).
    /// </summary>
    public static HttpClient CreateClient(Uri baseAddress, string apiKey, string? trustedFingerprint,
        Action<string>? onUntrustedCertificate = null)
    {
        var handler = new HttpClientHandler
        {
            // A redirect would carry the key to another address.
            AllowAutoRedirect = false,
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
            {
                if (errors == SslPolicyErrors.None) return true;
                if (certificate is null) return false;

                var fingerprint = certificate.GetCertHashString(HashAlgorithmName.SHA256);
                if (string.Equals(fingerprint, trustedFingerprint, StringComparison.OrdinalIgnoreCase)) return true;

                onUntrustedCertificate?.Invoke(fingerprint);
                return false;
            }
        };

        var client = new HttpClient(handler) { BaseAddress = baseAddress, Timeout = TimeSpan.FromSeconds(10) };
        client.DefaultRequestHeaders.Add("X-API-KEY", apiKey);
        client.DefaultRequestHeaders.Add("Accept", "application/json");
        return client;
    }

    /// <summary>Connected clients of every site, keyed by IP address.</summary>
    public static async Task<Dictionary<string, UniFiClient>> LoadAsync(HttpClient http, CancellationToken token)
    {
        var clients = new Dictionary<string, UniFiClient>(StringComparer.Ordinal);
        const string root = "/proxy/network/integration/v1/sites";

        foreach (var site in await ReadAllAsync(http, root, token))
        {
            var id = Text(site, "id");
            if (id is null) continue;

            foreach (var item in await ReadAllAsync(http, $"{root}/{Uri.EscapeDataString(id)}/clients", token))
            {
                var ip = Text(item, "ipAddress");
                if (ip is null) continue;

                var mac = DeviceIdentityHelper.NormalizeMac(Text(item, "macAddress"));
                var name = Text(item, "name");
                // An unnamed client is listed under its MAC address.
                if (DeviceIdentityHelper.NormalizeMac(name) is not null) name = null;

                clients[ip] = new UniFiClient(mac, name);
            }
        }

        return clients;
    }

    private static async Task<List<JsonElement>> ReadAllAsync(HttpClient http, string path, CancellationToken token)
    {
        var items = new List<JsonElement>();
        while (true)
        {
            using var response = await http.GetAsync($"{path}?offset={items.Count}&limit={PageSize}", token);
            response.EnsureSuccessStatusCode();

            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(token));
            var page = document.RootElement.GetProperty("data").EnumerateArray().Select(x => x.Clone()).ToList();
            items.AddRange(page);

            var total = document.RootElement.TryGetProperty("totalCount", out var t) ? t.GetInt32() : items.Count;
            if (page.Count == 0 || items.Count >= total) return items;
        }
    }

    private static string? Text(JsonElement item, string property) =>
        item.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String &&
        !string.IsNullOrWhiteSpace(value.GetString())
            ? value.GetString()
            : null;
}
