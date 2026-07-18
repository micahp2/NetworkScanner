using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using NetworkScanner.Core;

namespace NetworkScanner
{
    public partial class MDnsMonitorWindow : Window
    {
        private MDnsPacketMonitor? _monitor;
        private readonly ObservableCollection<PacketDisplayItem> _packets;
        private readonly ObservableCollection<StormDisplayItem> _storms;
        private readonly DispatcherTimer _elapsedTimer;
        private DateTime _startTime;
        private int _totalPackets = 0;
        private int _matterPackets = 0;
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, double> _currentRates;

        public MDnsMonitorWindow()
        {
            InitializeComponent();

            _packets = new ObservableCollection<PacketDisplayItem>();
            _storms = new ObservableCollection<StormDisplayItem>();
            _currentRates = new System.Collections.Concurrent.ConcurrentDictionary<string, double>();

            PacketsGrid.ItemsSource = _packets;
            StormsGrid.ItemsSource = _storms;

            _elapsedTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(1)
            };
            _elapsedTimer.Tick += ElapsedTimer_Tick;

            PopulateNetworkInterfaces();

            Closing += MDnsMonitorWindow_Closing;
        }

        private void PopulateNetworkInterfaces()
        {
            InterfaceCombo.Items.Add("All Interfaces (0.0.0.0)");
            
            try
            {
                var interfaces = NetworkInterface.GetAllNetworkInterfaces()
                    .Where(ni => ni.OperationalStatus == OperationalStatus.Up &&
                                 ni.NetworkInterfaceType != NetworkInterfaceType.Loopback);

                foreach (var ni in interfaces)
                {
                    var props = ni.GetIPProperties();
                    var ipv4 = props.UnicastAddresses
                        .FirstOrDefault(addr => addr.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
                    
                    if (ipv4 != null)
                    {
                        InterfaceCombo.Items.Add($"{ni.Name} ({ipv4.Address})");
                    }
                }
            }
            catch
            {
                // Fallback if interface enumeration fails
            }

            InterfaceCombo.SelectedIndex = 0;
        }

        private async void StartStopButton_Click(object sender, RoutedEventArgs e)
        {
            if (_monitor?.IsRunning == true)
            {
                await StopMonitoringAsync();
            }
            else
            {
                await StartMonitoringAsync();
            }
        }

        private async Task StartMonitoringAsync()
        {
            try
            {
                // Get selected interface
                string? interfaceAddress = null;
                if (InterfaceCombo.SelectedIndex > 0 && InterfaceCombo.SelectedItem is string selected)
                {
                    // Extract IP from "Name (IP)" format
                    var start = selected.LastIndexOf('(');
                    var end = selected.LastIndexOf(')');
                    if (start >= 0 && end > start)
                    {
                        interfaceAddress = selected.Substring(start + 1, end - start - 1);
                    }
                }

                _monitor = new MDnsPacketMonitor();
                _monitor.StatusChanged += OnStatusChanged;
                _monitor.PacketReceived += OnPacketReceived;
                _monitor.BroadcastStormDetected += OnBroadcastStormDetected;

                await _monitor.StartAsync(interfaceAddress);

                StartStopButton.Content = "Stop Monitor";
                StartStopButton.Background = System.Windows.Media.Brushes.DarkRed;
                InterfaceCombo.IsEnabled = false;
                
                _startTime = DateTime.Now;
                _elapsedTimer.Start();

                StatusText.Text = "Monitoring active - Listening for mDNS packets...";
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Failed to start monitor: {ex.Message}\n\nTry running as Administrator.",
                    "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                await StopMonitoringAsync();
            }
        }

        private async Task StopMonitoringAsync()
        {
            _elapsedTimer.Stop();

            if (_monitor != null)
            {
                await _monitor.StopAsync();
                _monitor.Dispose();
                _monitor = null;
            }

            StartStopButton.Content = "Start Monitor";
            StartStopButton.Background = new System.Windows.Media.SolidColorBrush(
                System.Windows.Media.Color.FromRgb(0x10, 0x7C, 0x41));
            InterfaceCombo.IsEnabled = true;

            StatusText.Text = $"Monitoring stopped - Captured {_totalPackets} packets";
        }

        private void OnStatusChanged(object? sender, string status)
        {
            Dispatcher.Invoke(() =>
            {
                StatusText.Text = status;
            });
        }

        private void OnPacketReceived(object? sender, MDnsPacketEventArgs e)
        {
            Dispatcher.Invoke(() =>
            {
                _totalPackets++;
                
                if (e.IsMatterQuery)
                {
                    _matterPackets++;
                }

                // Update current rate for this IP
                _currentRates.AddOrUpdate(e.SourceIP, 0.0, (key, oldValue) => 
                {
                    // This will be updated by the rate calculation in the monitor
                    return oldValue;
                });

                // Apply filter
                if (ShowMatterOnlyCheck.IsChecked == true && !e.IsMatterQuery)
                {
                    UpdateCounters();
                    return;
                }

                // Get query name
                string query = "";
                if (e.DnsPacket?.Queries.Count > 0)
                {
                    query = e.DnsPacket.Queries[0].Name;
                }

                // Calculate current rate (approximate from sliding window)
                double currentRate = 0.0;
                _currentRates.TryGetValue(e.SourceIP, out currentRate);

                var item = new PacketDisplayItem
                {
                    Timestamp = e.Timestamp.ToLocalTime(),
                    SourceIP = e.SourceIP,
                    PacketType = e.IsMatterQuery ? "Matter" : "mDNS",
                    Query = query,
                    FabricId = e.CompressedFabricId ?? "",
                    PacketLength = e.PacketLength,
                    CurrentRate = currentRate
                };

                _packets.Add(item);

                // Limit packet list to last 1000 entries
                while (_packets.Count > 1000)
                {
                    _packets.RemoveAt(0);
                }

                // Auto-scroll to new packet
                if (AutoScrollCheck.IsChecked == true && _packets.Count > 0)
                {
                    PacketsGrid.ScrollIntoView(_packets[_packets.Count - 1]);
                }

                UpdateCounters();
            });
        }

        private void OnBroadcastStormDetected(object? sender, BroadcastStormWarningEventArgs e)
        {
            Dispatcher.Invoke(() =>
            {
                // Update rate for this IP
                _currentRates.AddOrUpdate(e.SourceIP, e.PacketsPerSecond, (key, oldValue) => e.PacketsPerSecond);

                var item = new StormDisplayItem
                {
                    Timestamp = e.Timestamp.ToLocalTime(),
                    SourceIP = e.SourceIP,
                    PacketsPerSecond = e.PacketsPerSecond,
                    IsMatterRelated = e.IsMatterRelated,
                    IsMatterRelatedDisplay = e.IsMatterRelated ? "Yes" : "No",
                    WarningMessage = e.ToString()
                };

                _storms.Add(item);
                StormCountText.Text = $"{_storms.Count} event{(_storms.Count != 1 ? "s" : "")}";

                // Auto-scroll to new storm event
                if (_storms.Count > 0)
                {
                    StormsGrid.ScrollIntoView(_storms[_storms.Count - 1]);
                }

                // Play sound if enabled
                if (PlaySoundCheck.IsChecked == true)
                {
                    System.Media.SystemSounds.Exclamation.Play();
                }

                StatusText.Text = $"⚠️ STORM DETECTED: {e.SourceIP} at {e.PacketsPerSecond:F2} pps";
            });
        }

        private void UpdateCounters()
        {
            PacketCountText.Text = $"Packets: {_totalPackets}";
            MatterCountText.Text = $"Matter: {_matterPackets}";
        }

        private void ElapsedTimer_Tick(object? sender, EventArgs e)
        {
            var elapsed = DateTime.Now - _startTime;
            ElapsedTimeText.Text = $"{elapsed:hh\\:mm\\:ss}";
        }

        private void ClearButton_Click(object sender, RoutedEventArgs e)
        {
            _packets.Clear();
            _storms.Clear();
            _totalPackets = 0;
            _matterPackets = 0;
            _currentRates.Clear();
            UpdateCounters();
            StormCountText.Text = "0 events";
            StatusText.Text = _monitor?.IsRunning == true 
                ? "Monitoring active - Packet history cleared" 
                : "Ready - Click 'Start Monitor' to begin";
        }

        private void ExportButton_Click(object sender, RoutedEventArgs e)
        {
            if (_packets.Count == 0 && _storms.Count == 0)
            {
                MessageBox.Show("No data to export.", "Export", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var dlg = new SaveFileDialog
            {
                Filter = "CSV files|*.csv|All files|*.*",
                DefaultExt = "csv",
                FileName = $"mdns-monitor-{DateTime.Now:yyyyMMdd-HHmmss}",
            };

            if (dlg.ShowDialog() != true) return;

            try
            {
                using var writer = new StreamWriter(dlg.FileName);
                
                // Export packets
                writer.WriteLine("=== mDNS Packets ===");
                writer.WriteLine("Time,Source IP,Type,Query,Fabric ID,Size,Rate (pps)");
                foreach (var p in _packets)
                {
                    writer.WriteLine($"{p.Timestamp:yyyy-MM-dd HH:mm:ss.fff},{p.SourceIP},{p.PacketType}," +
                                   $"\"{p.Query}\",{p.FabricId},{p.PacketLength},{p.CurrentRate:F1}");
                }

                writer.WriteLine();
                writer.WriteLine("=== Broadcast Storm Events ===");
                writer.WriteLine("Time,Source IP,Packets/Sec,Matter Related,Warning");
                foreach (var s in _storms)
                {
                    writer.WriteLine($"{s.Timestamp:yyyy-MM-dd HH:mm:ss.fff},{s.SourceIP},{s.PacketsPerSecond:F2}," +
                                   $"{s.IsMatterRelatedDisplay},\"{s.WarningMessage}\"");
                }

                MessageBox.Show($"Exported {_packets.Count} packets and {_storms.Count} storm events.",
                    "Export Complete", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Export failed: {ex.Message}", "Error",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void SettingsButton_Click(object sender, RoutedEventArgs e)
        {
            SettingsPopup.IsOpen = !SettingsPopup.IsOpen;
        }

        private void FilterCheckBox_Changed(object sender, RoutedEventArgs e)
        {
            // Refresh the packet display based on filter
            // For now, new packets will be filtered, but existing ones remain
            // Could implement full re-filtering if needed
        }

        private async void MDnsMonitorWindow_Closing(object? sender, CancelEventArgs e)
        {
            if (_monitor?.IsRunning == true)
            {
                await StopMonitoringAsync();
            }
        }
    }

    // Display models for data binding
    public class PacketDisplayItem
    {
        public DateTime Timestamp { get; set; }
        public string SourceIP { get; set; } = "";
        public string PacketType { get; set; } = "";
        public string Query { get; set; } = "";
        public string FabricId { get; set; } = "";
        public int PacketLength { get; set; }
        public double CurrentRate { get; set; }
    }

    public class StormDisplayItem
    {
        public DateTime Timestamp { get; set; }
        public string SourceIP { get; set; } = "";
        public double PacketsPerSecond { get; set; }
        public bool IsMatterRelated { get; set; }
        public string IsMatterRelatedDisplay { get; set; } = "";
        public string WarningMessage { get; set; } = "";
    }
}
