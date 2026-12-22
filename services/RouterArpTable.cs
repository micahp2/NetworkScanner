namespace NetworkScanner.Services;

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;

/// <summary>
/// Reads a router's address table over SNMP v2c. The router sits between the subnets, so it
/// knows the MAC addresses that this PC's own ARP cache cannot.
/// </summary>
public static class RouterArpTable
{
    private static readonly ObjectIdentifier NetToMediaMac = new("1.3.6.1.2.1.4.22.1.2");
    private static readonly ObjectIdentifier OwnAddressInterface = new("1.3.6.1.2.1.4.20.1.2");
    private static readonly ObjectIdentifier InterfaceMac = new("1.3.6.1.2.1.2.2.1.6");

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    /// <summary>IPv4 default gateways of the adapters that are up.</summary>
    public static IReadOnlyList<IPAddress> DefaultGateways() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up)
            .SelectMany(n => n.GetIPProperties().GatewayAddresses)
            .Select(g => g.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))
            .Distinct()
            .ToList();

    /// <summary>
    /// MAC addresses by IP: the router's ARP entries and its own interface addresses.
    /// Throws if the router does not answer.
    /// </summary>
    public static async Task<Dictionary<string, string>> LoadAsync(IPEndPoint router, string community, CancellationToken token)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var entry in await WalkAsync(router, community, NetToMediaMac, token))
        {
            // The OID ends in <interface>.<a>.<b>.<c>.<d>
            var parts = entry.Id.ToNumerical();
            if (parts.Length < 4 || Mac(entry.Data) is not string mac) continue;
            result[string.Join('.', parts[^4..])] = mac;
        }

        // The router's own addresses are not in its ARP table.
        var interfaceMacs = new Dictionary<string, string>();
        foreach (var entry in await WalkAsync(router, community, InterfaceMac, token))
        {
            var parts = entry.Id.ToNumerical();
            if (Mac(entry.Data) is string mac) interfaceMacs[parts[^1].ToString()] = mac;
        }

        foreach (var entry in await WalkAsync(router, community, OwnAddressInterface, token))
        {
            var parts = entry.Id.ToNumerical();
            if (parts.Length >= 4 && interfaceMacs.TryGetValue(entry.Data.ToString(), out var mac))
                result.TryAdd(string.Join('.', parts[^4..]), mac);
        }

        return result;
    }

    private static async Task<List<Variable>> WalkAsync(IPEndPoint router, string community, ObjectIdentifier table, CancellationToken token)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(Limit);

        var entries = new List<Variable>();
        try
        {
            await Messenger.BulkWalkAsync(VersionCode.V2, router, new OctetString(community), OctetString.Empty,
                table, entries, 25, WalkMode.WithinSubtree, null!, null!, limit.Token).WaitAsync(limit.Token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            throw new System.TimeoutException("No SNMP answer. Check that SNMP is on and the community string is right.");
        }

        return entries;
    }

    private static string? Mac(ISnmpData data)
    {
        if (data is not OctetString octets) return null;
        var raw = octets.GetRaw();
        // Six bytes, and not empty, broadcast or multicast.
        if (raw.Length != 6 || raw.All(b => b == 0) || (raw[0] & 1) != 0) return null;
        return string.Join("-", raw.Select(b => b.ToString("X2")));
    }
}
