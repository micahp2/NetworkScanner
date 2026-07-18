# Discovery Packet Monitors (mDNS / SSDP / Matter)

## Quick Start

```csharp
using NetworkScanner.Core;

using var mdns = new MDnsPacketMonitor();
using var ssdp = new SsdpPacketMonitor();

mdns.PacketReceived += (_, e) =>
    Console.WriteLine($"{e.Protocol} {e.SourceIP} [{e.ServiceLabel}] {e.QueryName}");

mdns.BroadcastStormDetected += (_, e) =>
    Console.WriteLine($"⚠️ {e}");

await mdns.StartAsync();   // UDP 5353 — IPv4 + IPv6 multicast
await ssdp.StartAsync();   // UDP 1900 — 239.255.255.250
```

## Modules

| Type | Role |
|---|---|
| `MDnsPacketMonitor` | mDNS on 5353 (IPv4 `224.0.0.251`, IPv6 `ff02::fb`) |
| `SsdpPacketMonitor` | SSDP / UPnP discovery on 1900 |
| `DiscoveryServiceClassifier` | Maps DNS/SSDP names to labels (Matter, HomeKit, AirPlay, Cast, …) |

## Key Features

- Asynchronous packet listening with multicast join per interface when binding `0.0.0.0`
- 5-second sliding window; **15 pps** storm threshold (fixed default)
- Matter detection via `_matter._tcp` / `_matterc._udp` / `_matterd._udp` plus fabric ID extraction
- Shared `BroadcastStormWarningEventArgs` / `MDnsPacketEventArgs` with `Protocol`, `ServiceLabel(s)`, `QueryName`, `Detail`
- WinUI **Discovery** page: filter, search, sort, resizable columns, storm rows grouped by IP

## Events

### PacketReceived
Fired for every parsed discovery packet (mDNS or SSDP).

### BroadcastStormDetected
Fired when any source IP exceeds 15 packets/second in the sliding window.

### StatusChanged
Operational status updates (bind success, stop, errors).

## Example Output

```
[STATUS] mDNS monitor started on 0.0.0.0:5353
[STATUS] SSDP monitor started on 0.0.0.0:1900
mDNS 192.168.1.50 [Matter] device._matter._tcp.local
SSDP 192.168.1.20 [UPnP] uuid:…::urn:schemas-upnp-org:device:MediaRenderer:1
⚠️ mDNS_STORM: IP 192.168.1.50 exceeded threshold with 18.40 packets/sec (Matter-related) [Matter]
```

## Documentation

See [MDNS_MONITOR_GUIDE.md](../docs/MDNS_MONITOR_GUIDE.md) for architecture and API details.

## Requirements

- .NET 8.0+
- UDP 5353 / 1900 access (elevated privileges help when another process owns the port)
- Multicast-capable network interface

## Sliding Window

- `ConcurrentDictionary<string, ConcurrentQueue<DateTime>>` per source IP
- Prunes timestamps older than 5 seconds
- Rate = `packets_in_window / window_seconds`
