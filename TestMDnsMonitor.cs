using System;
using System.Threading;
using System.Threading.Tasks;
using NetworkScanner.Core;

namespace NetworkScanner
{
    /// <summary>
    /// Standalone test program for MDnsPacketMonitor
    /// Run with: dotnet run TestMDnsMonitor.cs
    /// </summary>
    public class TestMDnsMonitor
    {
        private static int _packetCount = 0;
        private static int _matterPacketCount = 0;
        private static int _stormCount = 0;
        private static readonly object _lockObj = new object();

        public static async Task RunTest()
        {
            Console.WriteLine("╔════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║     mDNS/Matter Packet Monitor - Live Network Test        ║");
            Console.WriteLine("╚════════════════════════════════════════════════════════════╝");
            Console.WriteLine();
            Console.WriteLine("This test will monitor mDNS traffic on port 5353 for 30 seconds.");
            Console.WriteLine("Press Ctrl+C to stop early.\n");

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
            monitor.StatusChanged += OnStatusChanged;
            monitor.PacketReceived += OnPacketReceived;
            monitor.BroadcastStormDetected += OnBroadcastStormDetected;

            try
            {
                Console.WriteLine("[TEST] Starting mDNS monitor...");
                
                // Start monitoring on all interfaces
                await monitor.StartAsync(null, cts.Token);

                Console.WriteLine("[TEST] Monitor is running. Listening for mDNS packets...\n");
                Console.WriteLine("═══════════════════════════════════════════════════════════\n");

                // Run for 30 seconds or until cancelled
                var statsTask = Task.Run(async () =>
                {
                    for (int i = 0; i < 30 && !cts.Token.IsCancellationRequested; i++)
                    {
                        await Task.Delay(1000, cts.Token);
                        
                        if (i > 0 && i % 10 == 0)
                        {
                            lock (_lockObj)
                            {
                                Console.WriteLine($"\n[STATS] {i}s elapsed - Packets: {_packetCount}, Matter: {_matterPacketCount}, Storms: {_stormCount}");
                            }
                        }
                    }
                }, cts.Token);

                await statsTask;
            }
            catch (OperationCanceledException)
            {
                Console.WriteLine("\n[TEST] Test cancelled by user.");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"\n[ERROR] {ex.GetType().Name}: {ex.Message}");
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
                Console.WriteLine($"  Total packets received: {_packetCount}");
                Console.WriteLine($"  Matter-related packets: {_matterPacketCount}");
                Console.WriteLine($"  Broadcast storm events: {_stormCount}");
                
                if (_packetCount == 0)
                {
                    Console.WriteLine("\n[INFO] No mDNS packets detected. This could mean:");
                    Console.WriteLine("  - No devices are broadcasting mDNS on your network");
                    Console.WriteLine("  - Firewall is blocking UDP port 5353");
                    Console.WriteLine("  - Administrator privileges may be required");
                    Console.WriteLine("  - Network interface doesn't support multicast");
                }
                else
                {
                    Console.WriteLine("\n[SUCCESS] mDNS monitor is working correctly!");
                }
                
                Console.WriteLine("\n[TEST] Test complete.");
            }
        }

        private static void OnStatusChanged(object? sender, string status)
        {
            Console.WriteLine($"[STATUS] {status}");
        }

        private static void OnPacketReceived(object? sender, MDnsPacketEventArgs e)
        {
            lock (_lockObj)
            {
                _packetCount++;
                
                if (e.IsMatterQuery)
                {
                    _matterPacketCount++;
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
                    if (_packetCount <= 10)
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
                    else if (_packetCount == 11)
                    {
                        Console.WriteLine("[INFO] Suppressing further non-Matter packet details (count continues)...");
                    }
                }
            }
        }

        private static void OnBroadcastStormDetected(object? sender, BroadcastStormWarningEventArgs e)
        {
            lock (_lockObj)
            {
                _stormCount++;
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"\n⚠️  {e}");
                Console.WriteLine($"    Timestamp: {e.Timestamp:yyyy-MM-dd HH:mm:ss.fff}");
                Console.ResetColor();
            }
        }
    }
}
