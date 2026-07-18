# mDNS/Matter Packet Monitor Module

## Quick Start

```csharp
using NetworkScanner.Core;

// Create and start monitor
using var monitor = new MDnsPacketMonitor();

monitor.BroadcastStormDetected += (s, e) => 
    Console.WriteLine($"⚠️ {e}");

await monitor.StartAsync();
```

## Key Features

✅ **Asynchronous packet sniffing** on port 5353  
✅ **5-second sliding window** for rate tracking  
✅ **15 packets/second threshold** for storm detection  
✅ **Matter protocol detection** (`_matter._tcp`)  
✅ **Compressed Fabric ID extraction** from DNS headers  

## Architecture

```
MDnsPacketMonitor
├── Listens on UDP port 5353
├── Joins multicast group 224.0.0.251
├── Parses DNS packets with compression support
├── Tracks packet rates per IP (sliding window)
├── Detects Matter queries (_matter._tcp)
├── Extracts Compressed Fabric IDs
└── Triggers warnings on broadcast storms
```

## Events

### PacketReceived
Fired for every mDNS packet with full DNS parsing.

### BroadcastStormDetected
Fired when any IP exceeds 15 packets/second.

### StatusChanged
Operational status updates.

## Example Output

```
[STATUS] mDNS monitor started on 0.0.0.0:5353
[MATTER] 14:23:45.123 - Source: 192.168.1.50, Length: 256 bytes
         Compressed Fabric ID: A1B2C3D4E5F67890
         Query: device._matter._tcp.local
⚠️ mDNS_BROADCAST_STORM: IP 192.168.1.50 exceeded threshold with 18.40 packets/sec (Matter-related)
```

## Documentation

See [MDNS_MONITOR_GUIDE.md](../docs/MDNS_MONITOR_GUIDE.md) for complete documentation.

## Examples

See [MDnsMonitorExample.cs](../examples/MDnsMonitorExample.cs) for working code samples.

## Requirements

- .NET 8.0+
- Administrator/root privileges (for multicast socket access)
- UDP port 5353 access
- Multicast-capable network interface

## Implementation Details

### Sliding Window Algorithm
- Uses `ConcurrentDictionary<string, ConcurrentQueue<DateTime>>`
- Automatically prunes timestamps older than 5 seconds
- Calculates rate as: `packets_in_window / 5.0`

### DNS Packet Parsing
- Full RFC 1035 compliance
- Handles DNS name compression (pointer following)
- Parses questions, answers, and resource records
- Extracts TXT record key-value pairs

### Matter Protocol Support
- Detects `_matter._tcp` service queries
- Extracts 16-character hex Fabric IDs from instance names
- Parses TXT records for CFI/CompressedFabricId fields
- Flags storm events as Matter-related when applicable

## Thread Safety

All operations are thread-safe using:
- `ConcurrentDictionary` for IP tracking
- `ConcurrentQueue` for timestamp storage
- Async/await patterns throughout
- Proper cancellation token support

## Performance

- **Memory**: O(n) where n = unique IPs in 5-second window
- **CPU**: Minimal with 100ms poll timeout
- **Network**: 64KB receive buffer, non-blocking I/O
- **Throughput**: Handles thousands of packets/second

## Integration

```csharp
// Add to existing NetworkScannerService
private MDnsPacketMonitor? _mdnsMonitor;

public async Task EnableMDnsMonitoring()
{
    _mdnsMonitor = new MDnsPacketMonitor();
    _mdnsMonitor.BroadcastStormDetected += (s, e) => 
        StatusChanged?.Invoke(this, e.ToString());
    await _mdnsMonitor.StartAsync();
}
```

## Testing

Run the example program with administrator privileges:

```bash
# Windows
dotnet run --project examples/MDnsMonitorExample.cs

# Linux/macOS
sudo dotnet run --project examples/MDnsMonitorExample.cs
```

## License

Part of NetworkScanner project - see main LICENSE file.
