using System;
using System.Threading;
using System.Threading.Tasks;
using NetworkScanner.Core;

Console.WriteLine("╔════════════════════════════════════════════════════════════╗");
Console.WriteLine("║     mDNS/Matter Packet Monitor - Live Network Test        ║");
Console.WriteLine("╚════════════════════════════════════════════════════════════╝");
Console.WriteLine();
Console.WriteLine("This test will monitor mDNS traffic on port 5353 for 30 seconds.");
Console.WriteLine("Press Ctrl+C to stop early.\n");

int packetCount = 0;
int matterPacketCount = 0;
int stormCount = 0;
object lockObj = new object();

using var monitor = new MDnsPacketMonitor();
using var cts = new CancellationTokenSource();

// Handle Ctrl+C
Console.CancelKeyPress += (sender, e) =>
{
    e.Cancel = true;
    cts.Cancel();
    Console.WriteLine("\n\nStopping monitor...");
};

// Subscribe to events
monitor.StatusChanged += (sender, status) =>
{
    Console.WriteLine($"[STATUS] {status}");
};

monitor.PacketReceived += (sender, e) =>
{
    lock (lockObj)
    {
        packetCount++;
        
        if (e.IsMatterQuery)
        {
            matterPacketCount++;
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine($"[MATTER] {e.Timestamp:HH:mm:ss.fff} from {e.SourceIP} ({e.PacketLength} bytes)");
            
            if (!string.IsNullOrEmpty(e.CompressedFabricId))
            {
                Console.WriteLine($"         Fabric ID: {e.CompressedFabricId}");
            }
            
            if (e.DnsPacket != null && e.DnsPacket.Queries.Count > 0)
            {
                foreach (var query in e.DnsPacket.Queries)
                {
                    Console.WriteLine($"         Query: {query.Name}");
                }
            }
            
            Console.ResetColor();
        }
        else
        {
            // Show first 10 non-Matter packets, then only show count
            if (packetCount <= 10)
            {
                Console.ForegroundColor = ConsoleColor.Gray;
                Console.WriteLine($"[mDNS] {e.Timestamp:HH:mm:ss.fff} from {e.SourceIP}");
                
                if (e.DnsPacket != null && e.DnsPacket.Queries.Count > 0)
                {
                    var firstQuery = e.DnsPacket.Queries[0];
                    Console.WriteLine($"       Query: {firstQuery.Name}");
                }
                
                Console.ResetColor();
            }
            else if (packetCount == 11)
            {
                Console.WriteLine("[INFO] Suppressing further non-Matter packet details (count continues)...");
            }
        }
    }
};

monitor.BroadcastStormDetected += (sender, e) =>
{
    lock (lockObj)
    {
        stormCount++;
        Console.ForegroundColor = ConsoleColor.Red;
        Console.WriteLine($"\n⚠️  {e}");
        Console.WriteLine($"    Timestamp: {e.Timestamp:yyyy-MM-dd HH:mm:ss.fff}");
        Console.ResetColor();
    }
};

try
{
    Console.WriteLine("[TEST] Starting mDNS monitor...");
    
    // Start monitoring on all interfaces
    await monitor.StartAsync(null, cts.Token);

    Console.WriteLine("[TEST] Monitor is running. Listening for mDNS packets...\n");
    Console.WriteLine("═══════════════════════════════════════════════════════════\n");

    // Run for 30 seconds or until cancelled
    for (int i = 0; i < 30 && !cts.Token.IsCancellationRequested; i++)
    {
        await Task.Delay(1000, cts.Token);
        
        if (i > 0 && i % 10 == 0)
        {
            lock (lockObj)
            {
                Console.WriteLine($"\n[STATS] {i}s elapsed - Packets: {packetCount}, Matter: {matterPacketCount}, Storms: {stormCount}");
            }
        }
    }
}
catch (OperationCanceledException)
{
    Console.WriteLine("\n[TEST] Test cancelled by user.");
}
catch (Exception ex)
{
    Console.WriteLine($"\n[ERROR] {ex.GetType().Name}: {ex.Message}");
    Console.WriteLine($"[ERROR] Stack: {ex.StackTrace}");
    if (ex.InnerException != null)
    {
        Console.WriteLine($"[ERROR] Inner: {ex.InnerException.Message}");
    }
}
finally
{
    await monitor.StopAsync();
    
    Console.WriteLine("\n═══════════════════════════════════════════════════════════");
    Console.WriteLine("\n[TEST] Final Results:");
    Console.WriteLine($"  Total packets received: {packetCount}");
    Console.WriteLine($"  Matter-related packets: {matterPacketCount}");
    Console.WriteLine($"  Broadcast storm events: {stormCount}");
    
    if (packetCount == 0)
    {
        Console.WriteLine("\n[INFO] No mDNS packets detected. This could mean:");
        Console.WriteLine("  - No devices are broadcasting mDNS on your network");
        Console.WriteLine("  - Firewall is blocking UDP port 5353");
        Console.WriteLine("  - Administrator privileges may be required");
        Console.WriteLine("  - Network interface doesn't support multicast");
        Console.WriteLine("\n[TIP] Try running as Administrator:");
        Console.WriteLine("  Right-click Command Prompt → Run as Administrator");
        Console.WriteLine("  Then run: dotnet run --project TestMDns");
    }
    else
    {
        Console.WriteLine("\n[SUCCESS] ✓ mDNS monitor is working correctly!");
        Console.WriteLine($"[SUCCESS] ✓ Successfully captured {packetCount} mDNS packets");
        if (matterPacketCount > 0)
        {
            Console.WriteLine($"[SUCCESS] ✓ Detected {matterPacketCount} Matter protocol packets");
        }
    }
    
    Console.WriteLine("\n[TEST] Test complete. Press any key to exit...");
    Console.ReadKey();
}
