using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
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

        private Socket? _udpSocketV4;
        private Socket? _udpSocketV6;
        private CancellationTokenSource? _cts;
        private Task? _listenerTaskV4;
        private Task? _listenerTaskV6;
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
        /// <param name="interfaceAddress">
        /// IPv4 or IPv6 address to bind. Null/empty monitors all interfaces (IPv4 + IPv6 when available).
        /// </param>
        public async Task StartAsync(string? interfaceAddress = null, CancellationToken cancellationToken = default)
        {
            if (_isRunning)
            {
                throw new InvalidOperationException("Monitor is already running.");
            }

            _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            
            try
            {
                IPAddress? preferred = null;
                if (!string.IsNullOrWhiteSpace(interfaceAddress))
                    preferred = IPAddress.Parse(interfaceAddress);

                var started = new List<string>();

                if (preferred is null || preferred.AddressFamily == AddressFamily.InterNetwork)
                {
                    var bindV4 = preferred ?? IPAddress.Any;
                    _udpSocketV4 = CreateAndBindSocket(AddressFamily.InterNetwork, bindV4);
                    var joinedV4 = JoinMulticastGroupV4(_udpSocketV4, IPAddress.Parse("224.0.0.251"), bindV4);
                    if (joinedV4 == 0 && preferred is not null)
                        throw new InvalidOperationException("Could not join IPv4 mDNS multicast group.");
                    if (joinedV4 > 0)
                    {
                        started.Add($"IPv4:{bindV4}({joinedV4})");
                        _listenerTaskV4 = Task.Run(() => ListenForPacketsAsync(_udpSocketV4, _cts.Token), _cts.Token);
                    }
                    else
                    {
                        CleanupSocket(ref _udpSocketV4);
                    }
                }

                if (preferred is null || preferred.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    try
                    {
                        var bindV6 = preferred ?? IPAddress.IPv6Any;
                        _udpSocketV6 = CreateAndBindSocket(AddressFamily.InterNetworkV6, bindV6);
                        var joinedV6 = JoinMulticastGroupV6(_udpSocketV6, IPAddress.Parse("ff02::fb"), bindV6);
                        if (joinedV6 == 0 && preferred is not null)
                            throw new InvalidOperationException("Could not join IPv6 mDNS multicast group.");
                        if (joinedV6 > 0)
                        {
                            started.Add($"IPv6:{FormatIp(bindV6)}({joinedV6})");
                            _listenerTaskV6 = Task.Run(() => ListenForPacketsAsync(_udpSocketV6, _cts.Token), _cts.Token);
                        }
                        else
                        {
                            CleanupSocket(ref _udpSocketV6);
                        }
                    }
                    catch (SocketException ex) when (preferred is null)
                    {
                        // IPv6 optional when monitoring "all interfaces"
                        StatusChanged?.Invoke(this, $"IPv6 mDNS unavailable: {ex.Message}");
                        CleanupSocket(ref _udpSocketV6);
                    }
                }

                if (started.Count == 0)
                {
                    throw new InvalidOperationException(
                        "Could not join mDNS multicast on any IPv4/IPv6 interface.");
                }

                _isRunning = true;
                StatusChanged?.Invoke(this, $"mDNS monitor started on {string.Join(", ", started)}:{MDNS_PORT}");
                await Task.CompletedTask;
            }
            catch (Exception ex)
            {
                _isRunning = false;
                CleanupAllSockets();
                StatusChanged?.Invoke(this, $"Failed to start mDNS monitor: {ex.Message}");
                throw;
            }
        }

        private static Socket CreateAndBindSocket(AddressFamily family, IPAddress bindAddress)
        {
            var socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            if (family == AddressFamily.InterNetworkV6)
            {
                try { socket.DualMode = false; } catch { /* older stacks */ }
            }
            socket.Bind(new IPEndPoint(bindAddress, MDNS_PORT));
            return socket;
        }

        private static string FormatIp(IPAddress address) =>
            address.Equals(IPAddress.IPv6Any) ? "[::]" : address.ToString();

        /// <summary>
        /// Joins 224.0.0.251 on one interface, or on every up IPv4 interface when binding to Any.
        /// </summary>
        private static int JoinMulticastGroupV4(Socket socket, IPAddress multicastAddress, IPAddress bindAddress)
        {
            if (!bindAddress.Equals(IPAddress.Any))
            {
                socket.SetSocketOption(
                    SocketOptionLevel.IP,
                    SocketOptionName.AddMembership,
                    new MulticastOption(multicastAddress, bindAddress));
                return 1;
            }

            var joined = 0;
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;

                foreach (var addr in ni.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily != AddressFamily.InterNetwork)
                        continue;

                    try
                    {
                        socket.SetSocketOption(
                            SocketOptionLevel.IP,
                            SocketOptionName.AddMembership,
                            new MulticastOption(multicastAddress, addr.Address));
                        joined++;
                    }
                    catch { /* skip */ }
                }
            }

            return joined;
        }

        /// <summary>
        /// Joins ff02::fb using interface indexes (required on Windows for IPv6 multicast).
        /// </summary>
        private static int JoinMulticastGroupV6(Socket socket, IPAddress multicastAddress, IPAddress bindAddress)
        {
            var joined = 0;

            if (!bindAddress.Equals(IPAddress.IPv6Any))
            {
                var index = FindInterfaceIndex(bindAddress);
                socket.SetSocketOption(
                    SocketOptionLevel.IPv6,
                    SocketOptionName.AddMembership,
                    new IPv6MulticastOption(multicastAddress, index));
                return 1;
            }

            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    !ni.Supports(NetworkInterfaceComponent.IPv6))
                    continue;

                var hasV6 = ni.GetIPProperties().UnicastAddresses
                    .Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6 && !a.Address.IsIPv6LinkLocal);
                // Link-local is fine for mDNS; include any IPv6-capable NIC.
                hasV6 = hasV6 || ni.GetIPProperties().UnicastAddresses
                    .Any(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6);

                if (!hasV6) continue;

                try
                {
                    var index = (int)ni.GetIPProperties().GetIPv6Properties().Index;
                    socket.SetSocketOption(
                        SocketOptionLevel.IPv6,
                        SocketOptionName.AddMembership,
                        new IPv6MulticastOption(multicastAddress, index));
                    joined++;
                }
                catch
                {
                    // skip interfaces that reject membership
                }
            }

            return joined;
        }

        private static long FindInterfaceIndex(IPAddress address)
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(address)))
                {
                    try { return ni.GetIPProperties().GetIPv6Properties().Index; }
                    catch { return 0; }
                }
            }
            return 0;
        }

        private static void CleanupSocket(ref Socket? socket)
        {
            try { socket?.Close(); } catch { /* ignore */ }
            try { socket?.Dispose(); } catch { /* ignore */ }
            socket = null;
        }

        private void CleanupAllSockets()
        {
            CleanupSocket(ref _udpSocketV4);
            CleanupSocket(ref _udpSocketV6);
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

            var tasks = new List<Task>();
            if (_listenerTaskV4 is not null) tasks.Add(_listenerTaskV4);
            if (_listenerTaskV6 is not null) tasks.Add(_listenerTaskV6);

            if (tasks.Count > 0)
            {
                try { await Task.WhenAll(tasks); }
                catch (OperationCanceledException) { /* expected */ }
            }

            CleanupAllSockets();
            _listenerTaskV4 = null;
            _listenerTaskV6 = null;

            StatusChanged?.Invoke(this, "mDNS monitor stopped");
        }

        private async Task ListenForPacketsAsync(Socket? socket, CancellationToken token)
        {
            if (socket is null) return;

            var buffer = new byte[65536];
            EndPoint remoteEndPoint = socket.AddressFamily == AddressFamily.InterNetworkV6
                ? new IPEndPoint(IPAddress.IPv6Any, 0)
                : new IPEndPoint(IPAddress.Any, 0);
            var lastErrorAt = DateTime.MinValue;

            while (!token.IsCancellationRequested && socket.IsBound)
            {
                try
                {
                    if (socket.Poll(100000, SelectMode.SelectRead))
                    {
                        var bytesReceived = socket.ReceiveFrom(buffer, ref remoteEndPoint);
                        
                        if (bytesReceived > 0)
                        {
                            var sourceIp = ((IPEndPoint)remoteEndPoint).Address.ToString();
                            var timestamp = DateTime.UtcNow;
                            await ProcessPacketAsync(buffer, bytesReceived, sourceIp, timestamp);
                        }
                    }
                    else
                    {
                        await Task.Delay(1, token);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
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
                    if ((DateTime.UtcNow - lastErrorAt).TotalSeconds >= 2)
                    {
                        lastErrorAt = DateTime.UtcNow;
                        StatusChanged?.Invoke(this, $"Error receiving packet: {ex.Message}");
                    }
                }
            }
        }

        private async Task ProcessPacketAsync(byte[] buffer, int length, string sourceIp, DateTime timestamp)
        {
            try
            {
                var dnsPacket = ParseDnsPacket(buffer, length);
                if (dnsPacket == null)
                    return;

                var names = dnsPacket.Queries.Select(q => q.Name)
                    .Concat(dnsPacket.Answers.Select(a => a.Name))
                    .Where(n => !string.IsNullOrWhiteSpace(n))
                    .ToList();

                var labels = DiscoveryServiceClassifier.ClassifyDnsNames(names);
                var isMatterQuery = DiscoveryServiceClassifier.IsMatter(labels) ||
                    names.Any(n => n.Contains(MATTER_SERVICE, StringComparison.OrdinalIgnoreCase));

                TrackPacket(sourceIp, timestamp);
                double currentRate = CalculatePacketRate(sourceIp, timestamp);
                
                if (currentRate > STORM_THRESHOLD_PPS)
                {
                    BroadcastStormDetected?.Invoke(this, new BroadcastStormWarningEventArgs
                    {
                        SourceIP = sourceIp,
                        PacketsPerSecond = currentRate,
                        Timestamp = timestamp,
                        IsMatterRelated = isMatterQuery,
                        Protocol = DiscoveryServiceClassifier.ProtocolMdns,
                        ServiceLabels = labels.ToList()
                    });
                }

                string? compressedFabricId = null;
                if (isMatterQuery)
                    compressedFabricId = ExtractCompressedFabricId(dnsPacket);

                var queryName = names.FirstOrDefault() ?? string.Empty;

                PacketReceived?.Invoke(this, new MDnsPacketEventArgs
                {
                    SourceIP = sourceIp,
                    Timestamp = timestamp,
                    PacketLength = length,
                    IsMatterQuery = isMatterQuery,
                    CompressedFabricId = compressedFabricId,
                    DnsPacket = dnsPacket,
                    Protocol = DiscoveryServiceClassifier.ProtocolMdns,
                    ServiceLabels = labels.ToList(),
                    ServiceLabel = DiscoveryServiceClassifier.JoinLabels(labels),
                    QueryName = queryName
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

        /// <summary>mDNS or SSDP.</summary>
        public string Protocol { get; set; } = DiscoveryServiceClassifier.ProtocolMdns;

        /// <summary>Human-readable service labels, e.g. Matter, HomeKit, AirPlay.</summary>
        public List<string> ServiceLabels { get; set; } = new();

        /// <summary>Comma-joined <see cref="ServiceLabels"/> for display.</summary>
        public string ServiceLabel { get; set; } = string.Empty;

        /// <summary>Primary DNS/SSDP name shown in the query column.</summary>
        public string QueryName { get; set; } = string.Empty;

        /// <summary>Optional extra detail (SSDP method/location, etc.).</summary>
        public string Detail { get; set; } = string.Empty;
    }

    public class BroadcastStormWarningEventArgs : EventArgs
    {
        public string SourceIP { get; set; } = string.Empty;
        public double PacketsPerSecond { get; set; }
        public DateTime Timestamp { get; set; }
        public bool IsMatterRelated { get; set; }
        public string Protocol { get; set; } = DiscoveryServiceClassifier.ProtocolMdns;
        public List<string> ServiceLabels { get; set; } = new();

        public override string ToString()
        {
            var services = ServiceLabels.Count > 0
                ? $" [{DiscoveryServiceClassifier.JoinLabels(ServiceLabels)}]"
                : string.Empty;
            return $"{Protocol}_STORM: IP {SourceIP} exceeded threshold with {PacketsPerSecond:F2} packets/sec" +
                   (IsMatterRelated ? " (Matter-related)" : "") +
                   services;
        }
    }

    #endregion
}
