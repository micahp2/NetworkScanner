# Discovery Monitor Guide (mDNS / SSDP / Matter)

## Overview

NetworkScanner’s discovery stack listens for local announcement traffic used by IoT and consumer devices:

| Monitor | Port | Multicast | Notes |
|---|---|---|---|
| `MDnsPacketMonitor` | 5353 | `224.0.0.251` / `ff02::fb` | Bonjour / Matter / AirPlay / Cast / … |
| `SsdpPacketMonitor` | 1900 | `239.255.255.250` | UPnP / SSDP NOTIFY & M-SEARCH replies |

Both share storm detection (15 packets/sec over a 5-second window) and `DiscoveryServiceClassifier` for human-readable service labels.

### WinUI Discovery page

In the WinUI app, open **Discovery** in the left nav:

- Start/stop monitoring; pick a NIC or all interfaces
- Packet table + storm sources grouped by IP (history via context menu)
- Protocol filter: All / mDNS / SSDP / Matter
- Top-bar search with highlight + Find next/prev
- Click headers to sort; drag edges to resize; drag headers to reorder (layouts persisted)

WPF still exposes the older single-protocol mDNS monitor window.

## Features

- ✅ **Asynchronous Packet Listening**: Non-blocking UDP sockets
- ✅ **IPv4 + IPv6 mDNS**: Dual-stack when the OS/interface supports it
- ✅ **SSDP / UPnP**: Passive 1900 discovery traffic
- ✅ **Service Classification**: Matter, HomeKit, AirPlay, Google Cast, printers, HTTP, …
- ✅ **Sliding Window Tracking**: 5-second rolling window for packet rate calculation
- ✅ **Broadcast Storm Detection**: Warnings when any IP exceeds 15 packets/second
- ✅ **Matter Fabric IDs**: Compressed Fabric ID extraction from Matter instance names
- ✅ **Event-Driven Architecture**: Subscribe to packet events, storm warnings, and status updates

## Architecture

### Core Components

1. **MDnsPacketMonitor**: mDNS listener + DNS parsing
2. **SsdpPacketMonitor**: SSDP listener + lightweight header parse
3. **DiscoveryServiceClassifier**: Name → service label mapping
4. **DnsPacket** / related types: DNS structure used by the mDNS path
5. **MDnsPacketEventArgs** / **BroadcastStormWarningEventArgs**: Shared event payloads (`Protocol`, `ServiceLabel(s)`, …)

### Packet Flow

```
UDP Socket (5353 or 1900)
    ↓
Multicast Group Join
    ↓
Packet Reception Loop
    ↓
Parse (DNS or SSDP headers)
    ↓
Service Classification
    ↓
Sliding Window Tracking
    ↓
Rate Calculation (packets / window)
    ↓
Storm Detection (> 15 pps)
    ↓
Event Notification
```

## Usage

### Basic Usage

```csharp
using NetworkScanner.Core;

using var monitor = new MDnsPacketMonitor();

monitor.PacketReceived += (sender, e) =>
{
    Console.WriteLine($"{e.Protocol} from {e.SourceIP} [{e.ServiceLabel}] {e.QueryName}");
    if (e.IsMatterQuery)
        Console.WriteLine($"  Fabric ID: {e.CompressedFabricId}");
};

monitor.BroadcastStormDetected += (sender, e) =>
{
    Console.WriteLine($"⚠️ STORM: {e}");
};

await monitor.StartAsync();
await Task.Delay(60000);
await monitor.StopAsync();
```

### With SSDP

```csharp
using var ssdp = new SsdpPacketMonitor();
ssdp.PacketReceived += (_, e) =>
    Console.WriteLine($"SSDP {e.SourceIP} {e.Detail}");
await ssdp.StartAsync();
```

### Monitoring Specific Interface

```csharp
// Monitor only one NIC address
await monitor.StartAsync("192.168.1.100");
```

### Advanced Usage with Statistics

```csharp
var packetCount = 0;
var matterDevices = new HashSet<string>();

monitor.PacketReceived += (sender, e) =>
{
    packetCount++;
    
    if (e.IsMatterQuery && !string.IsNullOrEmpty(e.CompressedFabricId))
    {
        matterDevices.Add(e.CompressedFabricId);
    }
};

await monitor.StartAsync();
await Task.Delay(300000); // 5 minutes
await monitor.StopAsync();

Console.WriteLine($"Total packets: {packetCount}");
Console.WriteLine($"Unique Matter devices: {matterDevices.Count}");
```

## Configuration

### Constants (Customizable)

```csharp
private const int MDNS_PORT = 5353;                    // mDNS standard port
private const int SLIDING_WINDOW_SECONDS = 5;         // Window size for rate calculation
private const double STORM_THRESHOLD_PPS = 15.0;      // Packets per second threshold
private const string MATTER_SERVICE = "_matter._tcp"; // Matter service identifier
```

### Multicast Group

The monitor automatically joins the mDNS multicast group:
- **IPv4**: `224.0.0.251`
- **Port**: `5353`

## Event Handlers

### 1. PacketReceived

Fired for every mDNS packet received.

```csharp
public event EventHandler<MDnsPacketEventArgs>? PacketReceived;
```

**Event Data:**
- `SourceIP`: IP address of the packet sender
- `Timestamp`: UTC timestamp of packet reception
- `PacketLength`: Size of the packet in bytes
- `IsMatterQuery`: Boolean indicating if this is a Matter-related query
- `CompressedFabricId`: Extracted Fabric ID (if available)
- `DnsPacket`: Parsed DNS packet structure

### 2. BroadcastStormDetected

Fired when an IP exceeds the packet rate threshold.

```csharp
public event EventHandler<BroadcastStormWarningEventArgs>? BroadcastStormDetected;
```

**Event Data:**
- `SourceIP`: IP address causing the storm
- `PacketsPerSecond`: Current packet rate
- `Timestamp`: UTC timestamp of detection
- `IsMatterRelated`: Boolean indicating if storm involves Matter packets

**Warning Format:**
```
mDNS_BROADCAST_STORM: IP 192.168.1.50 exceeded threshold with 18.40 packets/sec (Matter-related)
```

### 3. StatusChanged

Fired for operational status updates.

```csharp
public event EventHandler<string>? StatusChanged;
```

**Example Messages:**
- `"mDNS monitor started on 0.0.0.0:5353"`
- `"mDNS monitor stopped"`
- `"Error receiving packet: ..."`

## DNS Packet Structure

### DnsPacket

```csharp
public class DnsPacket
{
    public ushort TransactionId { get; set; }
    public ushort Flags { get; set; }
    public ushort QuestionCount { get; set; }
    public ushort AnswerCount { get; set; }
    public ushort AuthorityCount { get; set; }
    public ushort AdditionalCount { get; set; }
    public List<DnsQuestion> Queries { get; set; }
    public List<DnsResourceRecord> Answers { get; set; }
}
```

### DnsQuestion

```csharp
public class DnsQuestion
{
    public string Name { get; set; }  // e.g., "device._matter._tcp.local"
    public ushort Type { get; set; }  // DNS record type (A=1, PTR=12, TXT=16, etc.)
    public ushort Class { get; set; } // DNS class (IN=1)
}
```

### DnsResourceRecord

```csharp
public class DnsResourceRecord
{
    public string Name { get; set; }
    public ushort Type { get; set; }
    public ushort Class { get; set; }
    public uint TTL { get; set; }
    public ushort DataLength { get; set; }
    public byte[]? Data { get; set; }
}
```

## Compressed Fabric ID Extraction

The monitor extracts Compressed Fabric IDs from Matter queries using two methods:

### Method 1: Instance Name Pattern Matching

Searches for 16-character hexadecimal patterns in the DNS instance name:

```
<16-hex-chars>._matter._tcp.local
```

Example: `A1B2C3D4E5F67890._matter._tcp.local` → Fabric ID: `A1B2C3D4E5F67890`

### Method 2: TXT Record Parsing

Parses TXT records in DNS answers for explicit Fabric ID fields:

```
CFI=A1B2C3D4E5F67890
CompressedFabricId=A1B2C3D4E5F67890
```

## Sliding Window Algorithm

The monitor uses a concurrent queue-based sliding window to track packet rates:

1. **Packet Arrival**: Timestamp is added to IP-specific queue
2. **Window Maintenance**: Timestamps older than 5 seconds are removed
3. **Rate Calculation**: `packets_in_window / 5 seconds`
4. **Storm Detection**: If rate > 15 pps, trigger warning event

### Data Structure

```csharp
ConcurrentDictionary<string, ConcurrentQueue<DateTime>> _packetTracker
```

- **Key**: Source IP address
- **Value**: Queue of packet timestamps (UTC)

## Performance Considerations

### Memory Management

- Automatic cleanup of old timestamps outside the sliding window
- Concurrent collections for thread-safe operations
- Efficient DNS name parsing with compression pointer handling

### Network Performance

- Non-blocking socket operations with `Poll()`
- 100ms poll timeout to balance CPU usage and responsiveness
- 64KB receive buffer for large DNS packets

### Thread Safety

- All packet tracking uses `ConcurrentDictionary` and `ConcurrentQueue`
- Event handlers are invoked asynchronously
- Cancellation token support for graceful shutdown

## Requirements

### System Requirements

- **Operating System**: Windows, Linux, or macOS
- **.NET Version**: .NET 8.0 or higher
- **Permissions**: Administrator/root privileges may be required for raw socket access

### Network Requirements

- Access to UDP port 5353
- Ability to join multicast groups
- Network interface with multicast support

## Troubleshooting

### Issue: "Access Denied" when starting monitor

**Solution**: Run the application with administrator/root privileges:

```bash
# Windows
Run as Administrator

# Linux/macOS
sudo dotnet run
```

### Issue: No packets received

**Possible Causes:**
1. Firewall blocking UDP port 5353
2. No mDNS traffic on the network
3. Wrong network interface specified

**Solution:**
- Check firewall rules
- Verify mDNS traffic with Wireshark
- Use `null` for interface address to bind to all interfaces

### Issue: High CPU usage

**Possible Causes:**
1. Extremely high packet rate
2. Complex DNS packet parsing

**Solution:**
- Increase poll timeout (modify `Poll(100000)` parameter)
- Filter packets before processing
- Reduce event handler complexity

## Examples

See `examples/MDnsMonitorExample.cs` for complete working examples:

1. **Basic Monitoring**: Simple packet capture and logging
2. **Advanced Statistics**: Tracking and reporting with periodic updates
3. **Storm Detection**: Focused monitoring for broadcast storms

## Integration with NetworkScanner

The `MDnsPacketMonitor` can be integrated into the main NetworkScanner application:

```csharp
// In NetworkScannerService.cs
private MDnsPacketMonitor? _mdnsMonitor;

public async Task StartMDnsMonitoringAsync(string? interfaceAddress = null)
{
    _mdnsMonitor = new MDnsPacketMonitor();
    _mdnsMonitor.BroadcastStormDetected += OnMDnsStormDetected;
    await _mdnsMonitor.StartAsync(interfaceAddress);
}

private void OnMDnsStormDetected(object? sender, BroadcastStormWarningEventArgs e)
{
    StatusChanged?.Invoke(this, e.ToString());
    // Log to database, send alert, etc.
}
```

## API Reference

### Methods

#### StartAsync
```csharp
public async Task StartAsync(string? interfaceAddress = null, CancellationToken cancellationToken = default)
```
Starts the packet listener on the specified interface.

#### StopAsync
```csharp
public async Task StopAsync()
```
Stops the packet listener and cleans up resources.

#### Dispose
```csharp
public void Dispose()
```
Implements IDisposable for proper resource cleanup.

### Properties

#### IsRunning
```csharp
public bool IsRunning { get; }
```
Indicates whether the monitor is currently running.

## License

This module is part of the NetworkScanner project and follows the same license terms.

## Contributing

Contributions are welcome! Please ensure:
- Code follows existing style conventions
- All public APIs are documented
- Unit tests are included for new features
- Performance impact is considered

## Version History

- **v1.0.13** (2026-07-18): SSDP monitor, service classifier, IPv6 mDNS, WinUI Discovery page
- **v1.0.0** (2026-07-09): Initial mDNS / Matter monitor
  - Asynchronous packet listening
  - Sliding window tracking
  - Matter protocol support
  - Compressed Fabric ID extraction
  - Broadcast storm detection
