using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace NetworkScanner.Core
{
    /// <summary>
    /// Asynchronous packet listener that monitors mDNS/Matter traffic on port 5353
    /// and detects broadcast storms based on packet rate thresholds.
    /// </summary>
    public class MDnsPacketMonitor : IDisposable
    {
        private const int MDNS_PORT = 5353;
        private const int SLIDING_WINDOW_SECONDS = 5;
        private const double STORM_THRESHOLD_PPS = 15.0; // packets per second
        private const string MATTER_SERVICE = "_matter._tcp";

        private Socket? _udpSocket;
        private CancellationTokenSource? _cts;
        private Task? _listenerTask;
        private bool _isRunning;

        // Sliding window tracker: IP -> List of packet timestamps
        private readonly ConcurrentDictionary<string, ConcurrentQueue<DateTime>> _packetTracker;
        
        // Event handlers
        public event EventHandler<MDnsPacketEventArgs>? PacketReceived;
        public event EventHandler<BroadcastStormWarningEventArgs>? BroadcastStormDetected;
        public event EventHandler<string>? StatusChanged;

        public bool IsRunning => _isRunning;

        public MDnsPacketMonitor()
        {
            _packetTracker = new ConcurrentDictionary<string, ConcurrentQueue<DateTime>>(StringComparer.Ordinal);
        }

        /// <summary>
        /// Starts the asynchronous packet listener on the specified network interface.
        /// </summary>
        /// <param name="interfaceAddress">The IP address of the IoT interface to monitor. If null, binds to all interfaces.</param>
        public async Task StartAsync(string? interfaceAddress = null, CancellationToken cancellationToken = default)
        {
            if (_isRunning)
            {
                throw new InvalidOperationException("Monitor is already running.");
            }

            _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            
            try
            {
                // Create UDP socket for mDNS monitoring
                _udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                _udpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                
                IPAddress bindAddress = string.IsNullOrEmpty(interfaceAddress) 
                    ? IPAddress.Any 
                    : IPAddress.Parse(interfaceAddress);
                
                _udpSocket.Bind(new IPEndPoint(bindAddress, MDNS_PORT));
                
                // Join mDNS multicast group (224.0.0.251)
                var multicastAddress = IPAddress.Parse("224.0.0.251");
                _udpSocket.SetSocketOption(
                    SocketOptionLevel.IP,
                    SocketOptionName.AddMembership,
                    new MulticastOption(multicastAddress, bindAddress));

                _isRunning = true;
                StatusChanged?.Invoke(this, $"mDNS monitor started on {bindAddress}:{MDNS_PORT}");

                // Start the listener task
                _listenerTask = Task.Run(() => ListenForPacketsAsync(_cts.Token), _cts.Token);
                
                await Task.CompletedTask;
            }
            catch (Exception ex)
            {
                _isRunning = false;
                StatusChanged?.Invoke(this, $"Failed to start mDNS monitor: {ex.Message}");
                throw;
            }
        }

        /// <summary>
        /// Stops the packet listener.
        /// </summary>
        public async Task StopAsync()
        {
            if (!_isRunning)
            {
                return;
            }

            _isRunning = false;
            _cts?.Cancel();

            if (_listenerTask != null)
            {
                try
                {
                    await _listenerTask;
                }
                catch (OperationCanceledException)
                {
                    // Expected when cancelling
                }
            }

            _udpSocket?.Close();
            _udpSocket?.Dispose();
            _udpSocket = null;

            StatusChanged?.Invoke(this, "mDNS monitor stopped");
        }

        private async Task ListenForPacketsAsync(CancellationToken token)
        {
            var buffer = new byte[65536];
            EndPoint remoteEndPoint = new IPEndPoint(IPAddress.Any, 0);

            while (!token.IsCancellationRequested && _udpSocket != null)
            {
                try
                {
                    if (_udpSocket.Poll(100000, SelectMode.SelectRead)) // 100ms timeout
                    {
                        var bytesReceived = _udpSocket.ReceiveFrom(buffer, ref remoteEndPoint);
                        
                        if (bytesReceived > 0)
                        {
                            var sourceIp = ((IPEndPoint)remoteEndPoint).Address.ToString();
                            var timestamp = DateTime.UtcNow;
                            
                            // Process the packet
                            await ProcessPacketAsync(buffer, bytesReceived, sourceIp, timestamp);
                        }
                    }
                    else
                    {
                        await Task.Delay(1, token);
                    }
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.Interrupted || 
                                                   ex.SocketErrorCode == SocketError.OperationAborted)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    StatusChanged?.Invoke(this, $"Error receiving packet: {ex.Message}");
                }
            }
        }

        private async Task ProcessPacketAsync(byte[] buffer, int length, string sourceIp, DateTime timestamp)
        {
            try
            {
                // Parse DNS packet
                var dnsPacket = ParseDnsPacket(buffer, length);
                
                if (dnsPacket == null)
                {
                    return;
                }

                // Check if this is a Matter-related query
                bool isMatterQuery = dnsPacket.Queries.Any(q => q.Name.Contains(MATTER_SERVICE, StringComparison.OrdinalIgnoreCase));
                
                // Track packet in sliding window
                TrackPacket(sourceIp, timestamp);
                
                // Check for broadcast storm
                double currentRate = CalculatePacketRate(sourceIp, timestamp);
                
                if (currentRate > STORM_THRESHOLD_PPS)
                {
                    BroadcastStormDetected?.Invoke(this, new BroadcastStormWarningEventArgs
                    {
                        SourceIP = sourceIp,
                        PacketsPerSecond = currentRate,
                        Timestamp = timestamp,
                        IsMatterRelated = isMatterQuery
                    });
                }

                // Extract Compressed Fabric ID if this is a Matter query
                string? compressedFabricId = null;
                if (isMatterQuery)
                {
                    compressedFabricId = ExtractCompressedFabricId(dnsPacket);
                }

                // Raise packet received event
                PacketReceived?.Invoke(this, new MDnsPacketEventArgs
                {
                    SourceIP = sourceIp,
                    Timestamp = timestamp,
                    PacketLength = length,
                    IsMatterQuery = isMatterQuery,
                    CompressedFabricId = compressedFabricId,
                    DnsPacket = dnsPacket
                });

                await Task.CompletedTask;
            }
            catch (Exception ex)
            {
                StatusChanged?.Invoke(this, $"Error processing packet from {sourceIp}: {ex.Message}");
            }
        }

        private void TrackPacket(string sourceIp, DateTime timestamp)
        {
            var queue = _packetTracker.GetOrAdd(sourceIp, _ => new ConcurrentQueue<DateTime>());
            queue.Enqueue(timestamp);

            // Clean up old entries outside the sliding window
            var cutoffTime = timestamp.AddSeconds(-SLIDING_WINDOW_SECONDS);
            while (queue.TryPeek(out var oldestTime) && oldestTime < cutoffTime)
            {
                queue.TryDequeue(out _);
            }
        }

        private double CalculatePacketRate(string sourceIp, DateTime currentTime)
        {
            if (!_packetTracker.TryGetValue(sourceIp, out var queue))
            {
                return 0.0;
            }

            var cutoffTime = currentTime.AddSeconds(-SLIDING_WINDOW_SECONDS);
            var recentPackets = queue.Count(ts => ts >= cutoffTime);
            
            return recentPackets / (double)SLIDING_WINDOW_SECONDS;
        }

        private DnsPacket? ParseDnsPacket(byte[] buffer, int length)
        {
            if (length < 12) // Minimum DNS header size
            {
                return null;
            }

            try
            {
                var packet = new DnsPacket();
                int offset = 0;

                // Parse DNS header
                packet.TransactionId = ReadUInt16(buffer, ref offset);
                packet.Flags = ReadUInt16(buffer, ref offset);
                packet.QuestionCount = ReadUInt16(buffer, ref offset);
                packet.AnswerCount = ReadUInt16(buffer, ref offset);
                packet.AuthorityCount = ReadUInt16(buffer, ref offset);
                packet.AdditionalCount = ReadUInt16(buffer, ref offset);

                // Parse questions
                for (int i = 0; i < packet.QuestionCount && offset < length; i++)
                {
                    var question = new DnsQuestion();
                    question.Name = ReadDnsName(buffer, ref offset, length);
                    
                    if (offset + 4 <= length)
                    {
                        question.Type = ReadUInt16(buffer, ref offset);
                        question.Class = ReadUInt16(buffer, ref offset);
                        packet.Queries.Add(question);
                    }
                }

                // Parse answers (for extracting additional data)
                for (int i = 0; i < packet.AnswerCount && offset < length; i++)
                {
                    var answer = ParseResourceRecord(buffer, ref offset, length);
                    if (answer != null)
                    {
                        packet.Answers.Add(answer);
                    }
                }

                return packet;
            }
            catch
            {
                return null;
            }
        }

        private DnsResourceRecord? ParseResourceRecord(byte[] buffer, ref int offset, int length)
        {
            try
            {
                var record = new DnsResourceRecord();
                record.Name = ReadDnsName(buffer, ref offset, length);
                
                if (offset + 10 > length)
                {
                    return null;
                }

                record.Type = ReadUInt16(buffer, ref offset);
                record.Class = ReadUInt16(buffer, ref offset);
                record.TTL = ReadUInt32(buffer, ref offset);
                record.DataLength = ReadUInt16(buffer, ref offset);

                if (offset + record.DataLength <= length)
                {
                    record.Data = new byte[record.DataLength];
                    Buffer.BlockCopy(buffer, offset, record.Data, 0, record.DataLength);
                    offset += record.DataLength;
                }

                return record;
            }
            catch
            {
                return null;
            }
        }

        private string ReadDnsName(byte[] buffer, ref int offset, int length)
        {
            var parts = new List<string>();
            var visited = new HashSet<int>();
            int jumpCount = 0;
            int originalOffset = offset;
            bool jumped = false;

            while (offset < length && jumpCount < 20)
            {
                if (!visited.Add(offset))
                {
                    break; // Circular reference detected
                }

                byte labelLength = buffer[offset];

                if (labelLength == 0)
                {
                    offset++;
                    break;
                }

                // Check for compression pointer (top 2 bits set)
                if ((labelLength & 0xC0) == 0xC0)
                {
                    if (offset + 1 >= length)
                    {
                        break;
                    }

                    int pointer = ((labelLength & 0x3F) << 8) | buffer[offset + 1];
                    
                    if (!jumped)
                    {
                        originalOffset = offset + 2;
                        jumped = true;
                    }
                    
                    offset = pointer;
                    jumpCount++;
                    continue;
                }

                // Regular label
                offset++;
                if (offset + labelLength > length)
                {
                    break;
                }

                var label = Encoding.UTF8.GetString(buffer, offset, labelLength);
                parts.Add(label);
                offset += labelLength;
            }

            if (jumped)
            {
                offset = originalOffset;
            }

            return string.Join(".", parts);
        }

        private string? ExtractCompressedFabricId(DnsPacket packet)
        {
            try
            {
                // Look for Matter service instance names in queries and answers
                foreach (var query in packet.Queries)
                {
                    if (query.Name.Contains(MATTER_SERVICE, StringComparison.OrdinalIgnoreCase))
                    {
                        // Extract the instance name which contains the Compressed Fabric ID
                        // Format: <instance-name>._matter._tcp.local
                        var parts = query.Name.Split('.');
                        if (parts.Length > 0)
                        {
                            var instanceName = parts[0];
                            
                            // The Compressed Fabric ID is typically encoded in the instance name
                            // It's a 16-character hex string (8 bytes)
                            if (instanceName.Length >= 16)
                            {
                                // Try to extract hex-like patterns
                                var hexPattern = new System.Text.RegularExpressions.Regex(@"[0-9A-Fa-f]{16}");
                                var match = hexPattern.Match(instanceName);
                                
                                if (match.Success)
                                {
                                    return match.Value.ToUpperInvariant();
                                }
                            }
                            
                            // Alternative: return the full instance name for further processing
                            return instanceName;
                        }
                    }
                }

                // Check TXT records in answers for additional Matter metadata
                foreach (var answer in packet.Answers)
                {
                    if (answer.Type == 16 && answer.Data != null) // TXT record
                    {
                        var txtData = ParseTxtRecord(answer.Data);
                        if (txtData.ContainsKey("CFI") || txtData.ContainsKey("CompressedFabricId"))
                        {
                            return txtData.GetValueOrDefault("CFI") ?? txtData.GetValueOrDefault("CompressedFabricId");
                        }
                    }
                }
            }
            catch
            {
                // Silently fail if extraction is not possible
            }

            return null;
        }

        private Dictionary<string, string> ParseTxtRecord(byte[] data)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int offset = 0;

            while (offset < data.Length)
            {
                byte length = data[offset++];
                if (length == 0 || offset + length > data.Length)
                {
                    break;
                }

                var text = Encoding.UTF8.GetString(data, offset, length);
                offset += length;

                var parts = text.Split('=', 2);
                if (parts.Length == 2)
                {
                    result[parts[0]] = parts[1];
                }
            }

            return result;
        }

        private ushort ReadUInt16(byte[] buffer, ref int offset)
        {
            ushort value = (ushort)((buffer[offset] << 8) | buffer[offset + 1]);
            offset += 2;
            return value;
        }

        private uint ReadUInt32(byte[] buffer, ref int offset)
        {
            uint value = (uint)((buffer[offset] << 24) | (buffer[offset + 1] << 16) | 
                                (buffer[offset + 2] << 8) | buffer[offset + 3]);
            offset += 4;
            return value;
        }

        public void Dispose()
        {
            StopAsync().GetAwaiter().GetResult();
            _cts?.Dispose();
        }
    }

    #region Data Classes

    public class DnsPacket
    {
        public ushort TransactionId { get; set; }
        public ushort Flags { get; set; }
        public ushort QuestionCount { get; set; }
        public ushort AnswerCount { get; set; }
        public ushort AuthorityCount { get; set; }
        public ushort AdditionalCount { get; set; }
        public List<DnsQuestion> Queries { get; set; } = new List<DnsQuestion>();
        public List<DnsResourceRecord> Answers { get; set; } = new List<DnsResourceRecord>();
    }

    public class DnsQuestion
    {
        public string Name { get; set; } = string.Empty;
        public ushort Type { get; set; }
        public ushort Class { get; set; }
    }

    public class DnsResourceRecord
    {
        public string Name { get; set; } = string.Empty;
        public ushort Type { get; set; }
        public ushort Class { get; set; }
        public uint TTL { get; set; }
        public ushort DataLength { get; set; }
        public byte[]? Data { get; set; }
    }

    public class MDnsPacketEventArgs : EventArgs
    {
        public string SourceIP { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; }
        public int PacketLength { get; set; }
        public bool IsMatterQuery { get; set; }
        public string? CompressedFabricId { get; set; }
        public DnsPacket? DnsPacket { get; set; }
    }

    public class BroadcastStormWarningEventArgs : EventArgs
    {
        public string SourceIP { get; set; } = string.Empty;
        public double PacketsPerSecond { get; set; }
        public DateTime Timestamp { get; set; }
        public bool IsMatterRelated { get; set; }

        public override string ToString()
        {
            return $"mDNS_BROADCAST_STORM: IP {SourceIP} exceeded threshold with {PacketsPerSecond:F2} packets/sec" +
                   (IsMatterRelated ? " (Matter-related)" : "");
        }
    }

    #endregion
}
