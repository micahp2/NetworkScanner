using System;
using System.Threading;
using System.Threading.Tasks;
using NetworkScanner.Core;

namespace NetworkScanner.Examples
{
    /// <summary>
    /// Example program demonstrating the use of MDnsPacketMonitor
    /// for monitoring mDNS/Matter traffic and detecting broadcast storms.
    /// </summary>
    public class MDnsMonitorExample
    {
        public static async Task Main(string[] args)
        {
            Console.WriteLine("=== mDNS/Matter Packet Monitor Example ===");
            Console.WriteLine("This example monitors mDNS traffic on port 5353");
            Console.WriteLine("and detects broadcast storms from IoT devices.\n");

            // Create the monitor instance
            using var monitor = new MDnsPacketMonitor();

            // Subscribe to events
            monitor.StatusChanged += OnStatusChanged;
            monitor.PacketReceived += OnPacketReceived;
            monitor.BroadcastStormDetected += OnBroadcastStormDetected;

            // Create cancellation token for graceful shutdown
            using var cts = new CancellationTokenSource();
            
            // Handle Ctrl+C for graceful shutdown
            Console.CancelKeyPress += (sender, e) =>
            {
                e.Cancel = true;
                cts.Cancel();
                Console.WriteLine("\nShutdown requested...");
            };

            try
            {
                // Start monitoring on all interfaces (use specific IP for IoT interface)
                // Example: await monitor.StartAsync("192.168.1.100", cts.Token);
                await monitor.StartAsync(null, cts.Token);

                Console.WriteLine("Monitor is running. Press Ctrl+C to stop.\n");
                Console.WriteLine("Waiting for mDNS packets...\n");

                // Keep running until cancelled
                await Task.Delay(Timeout.Infinite, cts.Token);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("Monitor stopped by user.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex.Message}");
            }
            finally
            {
                await monitor.StopAsync();
                Console.WriteLine("Monitor shutdown complete.");
            }
        }

        private static void OnStatusChanged(object? sender, string status)
        {
            Console.WriteLine($"[STATUS] {status}");
        }

        private static void OnPacketReceived(object? sender, MDnsPacketEventArgs e)
        {
            // Log all packets (can be filtered to show only Matter queries)
            if (e.IsMatterQuery)
            {
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine($"[MATTER] {e.Timestamp:HH:mm:ss.fff} - Source: {e.SourceIP}, Length: {e.PacketLength} bytes");
                
                if (!string.IsNullOrEmpty(e.CompressedFabricId))
                {
                    Console.WriteLine($"         Compressed Fabric ID: {e.CompressedFabricId}");
                }

                if (e.DnsPacket != null)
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
                // Optionally log non-Matter mDNS packets
                // Console.WriteLine($"[mDNS] {e.Timestamp:HH:mm:ss.fff} - Source: {e.SourceIP}");
            }
        }

        private static void OnBroadcastStormDetected(object? sender, BroadcastStormWarningEventArgs e)
        {
            // Alert on broadcast storm detection
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"\n⚠️  {e}");
            Console.WriteLine($"    Timestamp: {e.Timestamp:yyyy-MM-dd HH:mm:ss.fff}");
            Console.ResetColor();
        }
    }

    /// <summary>
    /// Advanced example showing custom filtering and statistics tracking.
    /// </summary>
    public class AdvancedMDnsMonitorExample
    {
        private static int _totalPackets = 0;
        private static int _matterPackets = 0;
        private static readonly object _statsLock = new object();

        public static async Task RunAdvancedMonitoringAsync(string? interfaceAddress = null, int durationSeconds = 60)
        {
            Console.WriteLine("=== Advanced mDNS Monitor with Statistics ===\n");

            using var monitor = new MDnsPacketMonitor();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(durationSeconds));

            // Track statistics
            var stormEvents = new System.Collections.Concurrent.ConcurrentBag<BroadcastStormWarningEventArgs>();

            monitor.StatusChanged += (s, status) => Console.WriteLine($"[STATUS] {status}");
            
            monitor.PacketReceived += (s, e) =>
            {
                lock (_statsLock)
                {
                    _totalPackets++;
                    if (e.IsMatterQuery) _matterPackets++;
                }
            };

            monitor.BroadcastStormDetected += (s, e) =>
            {
                stormEvents.Add(e);
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine($"⚠️  STORM DETECTED: {e}");
                Console.ResetColor();
            };

            // Start monitoring
            await monitor.StartAsync(interfaceAddress, cts.Token);

            // Display statistics periodically
            var statsTask = Task.Run(async () =>
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    await Task.Delay(10000, cts.Token); // Every 10 seconds
                    
                    lock (_statsLock)
                    {
                        Console.WriteLine($"\n--- Statistics ---");
                        Console.WriteLine($"Total packets: {_totalPackets}");
                        Console.WriteLine($"Matter packets: {_matterPackets}");
                        Console.WriteLine($"Storm events: {stormEvents.Count}");
                        Console.WriteLine($"------------------\n");
                    }
                }
            }, cts.Token);

            try
            {
                await Task.Delay(Timeout.Infinite, cts.Token);
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("\nMonitoring period completed.");
            }

            await monitor.StopAsync();

            // Final report
            Console.WriteLine("\n=== Final Report ===");
            Console.WriteLine($"Total packets captured: {_totalPackets}");
            Console.WriteLine($"Matter-related packets: {_matterPackets}");
            Console.WriteLine($"Broadcast storm events: {stormEvents.Count}");
            
            if (stormEvents.Count > 0)
            {
                Console.WriteLine("\nStorm Events:");
                foreach (var storm in stormEvents.OrderBy(s => s.Timestamp))
                {
                    Console.WriteLine($"  - {storm.SourceIP}: {storm.PacketsPerSecond:F2} pps at {storm.Timestamp:HH:mm:ss}");
                }
            }
        }
    }
}
