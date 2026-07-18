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
    /// Listens for SSDP / UPnP discovery on UDP 1900 (239.255.255.250).
    /// </summary>
    public sealed class SsdpPacketMonitor : IDisposable
    {
        private const int SsdpPort = 1900;
        private const int SlidingWindowSeconds = 5;
        private const double StormThresholdPps = 15.0;

        private Socket? _udpSocket;
        private CancellationTokenSource? _cts;
        private Task? _listenerTask;
        private bool _isRunning;
        private readonly ConcurrentDictionary<string, ConcurrentQueue<DateTime>> _packetTracker =
            new(StringComparer.Ordinal);

        public event EventHandler<MDnsPacketEventArgs>? PacketReceived;
        public event EventHandler<BroadcastStormWarningEventArgs>? BroadcastStormDetected;
        public event EventHandler<string>? StatusChanged;

        public bool IsRunning => _isRunning;

        public async Task StartAsync(string? interfaceAddress = null, CancellationToken cancellationToken = default)
        {
            if (_isRunning)
                throw new InvalidOperationException("SSDP monitor is already running.");

            _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            try
            {
                _udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                _udpSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);

                var bindAddress = string.IsNullOrEmpty(interfaceAddress)
                    ? IPAddress.Any
                    : IPAddress.Parse(interfaceAddress);

                if (bindAddress.AddressFamily != AddressFamily.InterNetwork)
                {
                    // SSDP listener is IPv4-only in this build; skip quietly when an IPv6 NIC is selected.
                    StatusChanged?.Invoke(this, "SSDP skipped (IPv4 interface required)");
                    await Task.CompletedTask;
                    return;
                }

                _udpSocket.Bind(new IPEndPoint(bindAddress, SsdpPort));

                var multicast = IPAddress.Parse("239.255.255.250");
                var joined = JoinMulticastGroup(_udpSocket, multicast, bindAddress);
                if (joined == 0)
                    throw new InvalidOperationException("Could not join SSDP multicast group on any interface.");

                _isRunning = true;
                var where = bindAddress.Equals(IPAddress.Any)
                    ? $"all interfaces ({joined} memberships)"
                    : bindAddress.ToString();
                StatusChanged?.Invoke(this, $"SSDP monitor started on {where}:{SsdpPort}");

                _listenerTask = Task.Run(() => ListenAsync(_cts.Token), _cts.Token);
                await Task.CompletedTask;
            }
            catch (Exception ex)
            {
                _isRunning = false;
                CleanupSocket();
                StatusChanged?.Invoke(this, $"Failed to start SSDP monitor: {ex.Message}");
                throw;
            }
        }

        public async Task StopAsync()
        {
            if (!_isRunning) return;

            _isRunning = false;
            _cts?.Cancel();

            if (_listenerTask is not null)
            {
                try { await _listenerTask; }
                catch (OperationCanceledException) { /* expected */ }
            }

            CleanupSocket();
            StatusChanged?.Invoke(this, "SSDP monitor stopped");
        }

        private async Task ListenAsync(CancellationToken token)
        {
            var buffer = new byte[65536];
            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            var lastErrorAt = DateTime.MinValue;

            while (!token.IsCancellationRequested && _udpSocket is not null)
            {
                try
                {
                    if (_udpSocket.Poll(100000, SelectMode.SelectRead))
                    {
                        var n = _udpSocket.ReceiveFrom(buffer, ref remote);
                        if (n <= 0) continue;

                        var sourceIp = ((IPEndPoint)remote).Address.ToString();
                        ProcessPacket(buffer, n, sourceIp, DateTime.UtcNow);
                    }
                    else
                    {
                        await Task.Delay(1, token);
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException ex) when (
                    ex.SocketErrorCode is SocketError.Interrupted or SocketError.OperationAborted)
                {
                    break;
                }
                catch (ObjectDisposedException) { break; }
                catch (Exception ex)
                {
                    if ((DateTime.UtcNow - lastErrorAt).TotalSeconds >= 2)
                    {
                        lastErrorAt = DateTime.UtcNow;
                        StatusChanged?.Invoke(this, $"SSDP receive error: {ex.Message}");
                    }
                }
            }
        }

        private void ProcessPacket(byte[] buffer, int length, string sourceIp, DateTime timestamp)
        {
            try
            {
                var text = Encoding.UTF8.GetString(buffer, 0, length);
                if (text.IndexOf("SSDP", StringComparison.OrdinalIgnoreCase) < 0 &&
                    text.IndexOf("NOTIFY", StringComparison.OrdinalIgnoreCase) < 0 &&
                    text.IndexOf("M-SEARCH", StringComparison.OrdinalIgnoreCase) < 0 &&
                    text.IndexOf("HTTP/", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return;
                }

                var method = "SSDP";
                var firstLine = text.Split('\n')[0].Trim();
                if (firstLine.StartsWith("M-SEARCH", StringComparison.OrdinalIgnoreCase))
                    method = "M-SEARCH";
                else if (firstLine.StartsWith("NOTIFY", StringComparison.OrdinalIgnoreCase))
                    method = "NOTIFY";
                else if (firstLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                    method = "RESPONSE";

                var st = GetHeader(text, "ST");
                var nt = GetHeader(text, "NT");
                var usn = GetHeader(text, "USN");
                var server = GetHeader(text, "SERVER");
                var location = GetHeader(text, "LOCATION");

                var labels = DiscoveryServiceClassifier.ClassifySsdpHeaders(st, nt, usn, server);
                var detail = !string.IsNullOrWhiteSpace(st) ? st
                    : !string.IsNullOrWhiteSpace(nt) ? nt
                    : !string.IsNullOrWhiteSpace(usn) ? usn
                    : firstLine;

                TrackPacket(sourceIp, timestamp);
                var rate = CalculatePacketRate(sourceIp, timestamp);
                if (rate > StormThresholdPps)
                {
                    BroadcastStormDetected?.Invoke(this, new BroadcastStormWarningEventArgs
                    {
                        SourceIP = sourceIp,
                        PacketsPerSecond = rate,
                        Timestamp = timestamp,
                        IsMatterRelated = false,
                        Protocol = DiscoveryServiceClassifier.ProtocolSsdp,
                        ServiceLabels = labels.ToList()
                    });
                }

                PacketReceived?.Invoke(this, new MDnsPacketEventArgs
                {
                    SourceIP = sourceIp,
                    Timestamp = timestamp,
                    PacketLength = length,
                    Protocol = DiscoveryServiceClassifier.ProtocolSsdp,
                    ServiceLabels = labels.ToList(),
                    ServiceLabel = DiscoveryServiceClassifier.JoinLabels(labels),
                    QueryName = detail,
                    Detail = string.IsNullOrWhiteSpace(location) ? method : $"{method} · {location}",
                    IsMatterQuery = false
                });
            }
            catch (Exception ex)
            {
                StatusChanged?.Invoke(this, $"SSDP parse error from {sourceIp}: {ex.Message}");
            }
        }

        private static string? GetHeader(string message, string name)
        {
            foreach (var raw in message.Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                var idx = line.IndexOf(':');
                if (idx <= 0) continue;
                var key = line[..idx].Trim();
                if (!key.Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
                return line[(idx + 1)..].Trim();
            }
            return null;
        }

        private static int JoinMulticastGroup(Socket socket, IPAddress multicastAddress, IPAddress bindAddress)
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

        private void TrackPacket(string sourceIp, DateTime timestamp)
        {
            var queue = _packetTracker.GetOrAdd(sourceIp, _ => new ConcurrentQueue<DateTime>());
            queue.Enqueue(timestamp);
            var cutoff = timestamp.AddSeconds(-SlidingWindowSeconds);
            while (queue.TryPeek(out var oldest) && oldest < cutoff)
                queue.TryDequeue(out _);
        }

        private double CalculatePacketRate(string sourceIp, DateTime currentTime)
        {
            if (!_packetTracker.TryGetValue(sourceIp, out var queue))
                return 0;
            var cutoff = currentTime.AddSeconds(-SlidingWindowSeconds);
            return queue.Count(ts => ts >= cutoff) / (double)SlidingWindowSeconds;
        }

        private void CleanupSocket()
        {
            try { _udpSocket?.Close(); } catch { /* ignore */ }
            try { _udpSocket?.Dispose(); } catch { /* ignore */ }
            _udpSocket = null;
        }

        public void Dispose()
        {
            StopAsync().GetAwaiter().GetResult();
            _cts?.Dispose();
        }
    }
}
