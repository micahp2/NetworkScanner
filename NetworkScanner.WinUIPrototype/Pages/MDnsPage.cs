using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using NetworkScanner.Core;
using NetworkScanner.WinUIPrototype.Common;
using NetworkScanner.WinUIPrototype.Models;
using NetworkScanner.WinUIPrototype.ViewModels;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace NetworkScanner.WinUIPrototype.Pages;

/// <summary>
/// Full-view discovery monitor (mDNS, SSDP, Matter), matching Live Scan / Deep Info shell chrome.
/// </summary>
public sealed class MDnsPage : Page
{
    private readonly ObservableCollection<PacketDisplayItem> _packets = new();
    private readonly List<PacketDisplayItem> _packetHistory = new();
    private readonly ObservableCollection<StormIpSummary> _stormSummaries = new();
    private readonly List<StormDisplayItem> _stormEvents = new();
    private readonly Dictionary<string, StormIpSummary> _stormByIp = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<PacketDisplayItem> _pendingPackets = new();
    private readonly ConcurrentQueue<StormDisplayItem> _pendingStorms = new();
    private readonly DispatcherQueueTimer _elapsedTimer;
    private readonly DispatcherQueueTimer _flushTimer;
    private readonly ComboBox _interfaceCombo;
    private readonly Button _startStopButton;
    private readonly ComboBox _filterCombo;
    private readonly CheckBox _autoScrollCheck;
    private readonly CheckBox _playSoundCheck;
    private readonly ListView _packetsList;
    private readonly ListView _stormsList;
    private readonly ResizableColumnTable _packetsTable;
    private readonly ResizableColumnTable _stormsTable;
    private readonly TextBlock _statusText;
    private readonly TextBlock _packetCountText;
    private readonly TextBlock _matterCountText;
    private readonly TextBlock _ssdpCountText;
    private readonly TextBlock _elapsedText;
    private readonly TextBlock _stormCountText;
    private readonly ScannerViewModel _scanner;
    private readonly DispatcherQueueTimer _searchDebounceTimer;
    private readonly List<object> _searchMatches = new();

    private MDnsPacketMonitor? _monitor;
    private SsdpPacketMonitor? _ssdpMonitor;
    private DateTime _startTime;
    private int _totalPackets;
    private int _matterPackets;
    private int _ssdpPackets;
    private int _pendingMatterCount;
    private int _pendingSsdpCount;
    private string? _pendingStatus;
    private bool _stormSoundPending;
    private bool _isResizingSplit;
    private double _resizeStartY;
    private double _packetsStartHeight;
    private RowDefinition? _packetsRow;
    private RowDefinition? _stormsRow;
    private Grid? _splitHost;
    private string _packetSortKey = "Time";
    private bool _packetSortAscending;
    private string _stormSortKey = "LastSeen";
    private bool _stormSortAscending;
    private int _currentSearchIndex = -1;
    private bool _isDiscoveryActive;

    public MDnsPage()
    {
        _scanner = ((App)Application.Current).ScannerViewModel;

        _interfaceCombo = new ComboBox
        {
            MinWidth = 240,
            Height = 32,
            VerticalAlignment = VerticalAlignment.Center
        };
        PopulateNetworkInterfaces();

        _startStopButton = new Button
        {
            Content = "Start Monitor",
            MinWidth = 120,
            Background = Brush(0xFF, 0x10, 0x7C, 0x41),
            Foreground = Brush(0xFF, 0xFF, 0xFF, 0xFF)
        };
        _startStopButton.Click += async (_, _) =>
        {
            if (IsMonitoring)
                await StopMonitoringAsync();
            else
                await StartMonitoringAsync();
        };

        var clearButton = new Button { Content = "Clear", MinWidth = 72 };
        clearButton.Click += (_, _) => ClearHistory();

        var exportButton = new Button { Content = "Export CSV", MinWidth = 100 };
        exportButton.Click += async (_, _) => await ExportAsync();

        _filterCombo = new ComboBox
        {
            MinWidth = 120,
            Height = 32,
            VerticalAlignment = VerticalAlignment.Center
        };
        foreach (var filter in new[] { "All", "mDNS", "SSDP", "Matter" })
            _filterCombo.Items.Add(filter);
        _filterCombo.SelectedIndex = 0;
        _filterCombo.SelectionChanged += (_, _) => ApplyVisibleFilters(resetSearchIndex: true);

        _autoScrollCheck = new CheckBox { Content = "Auto-scroll", IsChecked = true, VerticalAlignment = VerticalAlignment.Center };
        _playSoundCheck = new CheckBox { Content = "Sound on storm", IsChecked = true, VerticalAlignment = VerticalAlignment.Center };

        var titleCard = Card(new Thickness(0, 0, 0, 8));
        titleCard.Background = Brush(0xFF, 0x16, 0x16, 0x18);
        var titleGrid = new Grid { Padding = new Thickness(4, 2, 4, 2) };
        titleGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        titleGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        titleGrid.Children.Add(new TextBlock
        {
            Text = "Discovery Monitor",
            FontSize = 20,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center
        });
        var titleHint = new TextBlock
        {
            Text = "mDNS (IPv4/IPv6) · SSDP · Matter / Bonjour / UPnP",
            Opacity = 0.65,
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center
        };
        Grid.SetColumn(titleHint, 1);
        titleGrid.Children.Add(titleHint);
        titleCard.Child = titleGrid;

        var controlsInner = new StackPanel { Spacing = 10, Padding = new Thickness(12) };
        var row1 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        row1.Children.Add(new TextBlock
        {
            Text = "Interface",
            VerticalAlignment = VerticalAlignment.Center,
            Opacity = 0.85
        });
        row1.Children.Add(_interfaceCombo);
        row1.Children.Add(_startStopButton);
        row1.Children.Add(clearButton);
        row1.Children.Add(exportButton);

        var row2 = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16 };
        row2.Children.Add(new TextBlock
        {
            Text = "Filter",
            VerticalAlignment = VerticalAlignment.Center,
            Opacity = 0.85
        });
        row2.Children.Add(_filterCombo);
        row2.Children.Add(_autoScrollCheck);
        row2.Children.Add(_playSoundCheck);

        controlsInner.Children.Add(row1);
        controlsInner.Children.Add(row2);
        var controlsCard = Card(new Thickness(0, 0, 0, 8));
        controlsCard.Child = controlsInner;

        _stormCountText = new TextBlock { Text = "0 events", Opacity = 0.7, FontSize = 12 };

        _packetsTable = new ResizableColumnTable(
            new[]
            {
                new ResizableColumnTable.ColumnDef("Time", "Time", "TimeText", 100, 70, 0.85),
                new ResizableColumnTable.ColumnDef("SourceIP", "Source IP", "SourceIP", 140, 90),
                new ResizableColumnTable.ColumnDef("Protocol", "Proto", "Protocol", 70, 50, SemiBold: true),
                new ResizableColumnTable.ColumnDef("Service", "Service", "PacketType", 140, 70, 0.9),
                new ResizableColumnTable.ColumnDef("Query", "Query / Detail", "Query", 420, 120),
                new ResizableColumnTable.ColumnDef("Size", "Size", "PacketLength", 60, 40, 0.75),
            },
            "discovery-packets-columns-winui.json",
            _packets,
            bindSearchHighlight: true);
        _packetsList = _packetsTable.ListView;
        _packetsList.ContainerContentChanging += OnListContainerContentChanging;
        _packetsTable.ColumnSortRequested += SortPacketsBy;
        _packetsTable.SetSortState(_packetSortKey, _packetSortAscending);

        _stormsTable = new ResizableColumnTable(
            new[]
            {
                new ResizableColumnTable.ColumnDef("SourceIP", "Source IP", "SourceIP", 140, 90, SemiBold: true),
                new ResizableColumnTable.ColumnDef("Events", "Events", "EventCount", 70, 50),
                new ResizableColumnTable.ColumnDef("LastSeen", "Last Seen", "TimeText", 110, 80, 0.85),
                new ResizableColumnTable.ColumnDef("Latest", "Latest", "LatestRateText", 90, 70),
                new ResizableColumnTable.ColumnDef("Max", "Max", "MaxRateText", 90, 70),
                new ResizableColumnTable.ColumnDef("Protos", "Protos", "ProtocolsText", 100, 60),
                new ResizableColumnTable.ColumnDef("Services", "Services", "ServicesText", 180, 80),
                new ResizableColumnTable.ColumnDef("Warning", "Latest warning", "WarningMessage", 420, 120, 0.85),
            },
            "discovery-storms-columns-winui.json",
            _stormSummaries,
            bindSearchHighlight: true);
        _stormsList = _stormsTable.ListView;
        _stormsList.ContainerContentChanging += OnListContainerContentChanging;
        _stormsTable.ColumnSortRequested += SortStormsBy;
        _stormsTable.SetSortState(_stormSortKey, _stormSortAscending);

        var packetsCard = Card(new Thickness(0));
        var packetsPanel = new Grid();
        packetsPanel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        packetsPanel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var packetsHeader = SectionHeader("Packets", null);
        Grid.SetRow(packetsHeader, 0);
        Grid.SetRow(_packetsTable.Root, 1);
        packetsPanel.Children.Add(packetsHeader);
        packetsPanel.Children.Add(_packetsTable.Root);
        packetsCard.Child = packetsPanel;

        var stormsCard = Card(new Thickness(0));
        var stormsPanel = new Grid { MinHeight = 120 };
        stormsPanel.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        stormsPanel.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var stormsHeader = SectionHeader("Storm Sources (grouped by IP)", _stormCountText);
        Grid.SetRow(stormsHeader, 0);
        Grid.SetRow(_stormsTable.Root, 1);
        stormsPanel.Children.Add(stormsHeader);
        stormsPanel.Children.Add(_stormsTable.Root);
        stormsCard.Child = stormsPanel;

        _packetsRow = new RowDefinition { Height = new GridLength(2, GridUnitType.Star), MinHeight = 120 };
        _stormsRow = new RowDefinition { Height = new GridLength(1, GridUnitType.Star), MinHeight = 120 };
        _splitHost = new Grid();
        _splitHost.RowDefinitions.Add(_packetsRow);
        _splitHost.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
        _splitHost.RowDefinitions.Add(_stormsRow);
        Grid.SetRow(packetsCard, 0);
        Grid.SetRow(stormsCard, 2);
        _splitHost.Children.Add(packetsCard);
        _splitHost.Children.Add(CreateVerticalSplitter());
        _splitHost.Children.Add(stormsCard);

        _statusText = new TextBlock
        {
            Text = "Ready — click Start Monitor to listen for mDNS and SSDP traffic",
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.Wrap
        };
        _packetCountText = new TextBlock { Text = "Packets: 0", Margin = new Thickness(0, 0, 16, 0) };
        _matterCountText = new TextBlock
        {
            Text = "Matter: 0",
            Foreground = Brush(0xFF, 0x4A, 0x8D, 0xF7),
            Margin = new Thickness(0, 0, 16, 0)
        };
        _ssdpCountText = new TextBlock
        {
            Text = "SSDP: 0",
            Foreground = Brush(0xFF, 0x8B, 0xC3, 0x4A),
            Margin = new Thickness(0, 0, 16, 0)
        };
        _elapsedText = new TextBlock { Text = "00:00:00", Opacity = 0.75 };

        var statusCard = Card(new Thickness(0));
        var statusGrid = new Grid { Padding = new Thickness(12, 8, 12, 8) };
        statusGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        statusGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(_statusText, 0);
        var counters = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center
        };
        counters.Children.Add(_packetCountText);
        counters.Children.Add(_matterCountText);
        counters.Children.Add(_ssdpCountText);
        counters.Children.Add(_elapsedText);
        Grid.SetColumn(counters, 1);
        statusGrid.Children.Add(_statusText);
        statusGrid.Children.Add(counters);
        statusCard.Child = statusGrid;

        var root = new Grid { Background = Brush(0xFF, 0x0E, 0x0F, 0x11) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        Grid.SetRow(titleCard, 0);
        Grid.SetRow(controlsCard, 1);
        Grid.SetRow(_splitHost, 2);
        Grid.SetRow(statusCard, 3);
        root.Children.Add(titleCard);
        root.Children.Add(controlsCard);
        root.Children.Add(_splitHost);
        root.Children.Add(statusCard);

        Content = root;

        _elapsedTimer = DispatcherQueue.CreateTimer();
        _elapsedTimer.Interval = TimeSpan.FromSeconds(1);
        _elapsedTimer.IsRepeating = true;
        _elapsedTimer.Tick += (_, _) =>
        {
            var elapsed = DateTime.Now - _startTime;
            _elapsedText.Text = elapsed.ToString(@"hh\:mm\:ss");
        };

        // Batch UI mutations so mDNS announcement bursts don't tear down the ListView.
        _flushTimer = DispatcherQueue.CreateTimer();
        _flushTimer.Interval = TimeSpan.FromMilliseconds(150);
        _flushTimer.IsRepeating = true;
        _flushTimer.Tick += (_, _) => FlushPendingUi();

        _searchDebounceTimer = DispatcherQueue.CreateTimer();
        _searchDebounceTimer.Interval = TimeSpan.FromMilliseconds(120);
        _searchDebounceTimer.IsRepeating = false;
        _searchDebounceTimer.Tick += (_, _) => ApplyVisibleFilters(resetSearchIndex: true);

        _scanner.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(ScannerViewModel.SearchText) or nameof(ScannerViewModel.IsSearching))
            {
                _searchDebounceTimer.Stop();
                _searchDebounceTimer.Start();
            }
        };

        Loaded += (_, _) =>
        {
            _isDiscoveryActive = true;
            ApplyVisibleFilters(resetSearchIndex: false);
        };
        Unloaded += (_, _) =>
        {
            _isDiscoveryActive = false;
            if (Application.Current is App { MainWindow: MainWindow main })
                main.ClearDiscoverySearchOverride();
        };
    }

    public int DiscoveryMatchCount => _searchMatches.Count;
    public bool CanNavigateDiscoverySearch => _searchMatches.Count > 0;

    public void FindNextMatch() => NavigateSearch(+1);

    public void FindPreviousMatch() => NavigateSearch(-1);

    public async Task StopIfRunningAsync()
    {
        if (IsMonitoring)
            await StopMonitoringAsync();
    }

    private bool IsMonitoring =>
        _monitor?.IsRunning == true || _ssdpMonitor?.IsRunning == true;

    private void PopulateNetworkInterfaces()
    {
        _interfaceCombo.Items.Add(new InterfaceItem("All Interfaces", null));

        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces()
                .Where(ni => ni.OperationalStatus == OperationalStatus.Up &&
                             ni.NetworkInterfaceType != NetworkInterfaceType.Loopback);

            foreach (var ni in interfaces)
            {
                var unicast = ni.GetIPProperties().UnicastAddresses;
                var ipv4 = unicast.FirstOrDefault(addr => addr.Address.AddressFamily == AddressFamily.InterNetwork);
                if (ipv4 is not null)
                {
                    _interfaceCombo.Items.Add(new InterfaceItem(
                        $"{ni.Name} ({ipv4.Address})",
                        ipv4.Address.ToString()));
                }

                foreach (var addr in unicast.Where(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6))
                {
                    if (IPAddress.IsLoopback(addr.Address))
                        continue;

                    var ip = addr.Address.ToString();
                    var scope = ip.StartsWith("fe80:", StringComparison.OrdinalIgnoreCase) ? "link-local" : "global";
                    _interfaceCombo.Items.Add(new InterfaceItem(
                        $"{ni.Name} ({ip}) [{scope} IPv6]",
                        ip));
                }
            }
        }
        catch
        {
            // ignore enumeration failures
        }

        _interfaceCombo.SelectedIndex = 0;
        _interfaceCombo.DisplayMemberPath = nameof(InterfaceItem.Label);
    }

    private async Task StartMonitoringAsync()
    {
        try
        {
            string? interfaceAddress = null;
            if (_interfaceCombo.SelectedItem is InterfaceItem item)
                interfaceAddress = item.Address;

            _monitor = new MDnsPacketMonitor();
            _monitor.StatusChanged += OnStatusChanged;
            _monitor.PacketReceived += OnPacketReceived;
            _monitor.BroadcastStormDetected += OnBroadcastStormDetected;

            await _monitor.StartAsync(interfaceAddress);

            string? ssdpWarning = null;
            _ssdpMonitor = new SsdpPacketMonitor();
            _ssdpMonitor.StatusChanged += OnStatusChanged;
            _ssdpMonitor.PacketReceived += OnPacketReceived;
            _ssdpMonitor.BroadcastStormDetected += OnBroadcastStormDetected;

            try
            {
                await _ssdpMonitor.StartAsync(interfaceAddress);
                if (!_ssdpMonitor.IsRunning)
                    ssdpWarning = "SSDP did not start (IPv4 interface may be required)";
            }
            catch (Exception ssdpEx)
            {
                ssdpWarning = ssdpEx.Message;
                try { _ssdpMonitor.Dispose(); } catch { /* ignore */ }
                _ssdpMonitor = null;
            }

            _startStopButton.Content = "Stop Monitor";
            _startStopButton.Background = Brush(0xFF, 0xC4, 0x2B, 0x1C);
            _interfaceCombo.IsEnabled = false;
            _startTime = DateTime.Now;
            _elapsedTimer.Start();
            _flushTimer.Start();
            _statusText.Text = ssdpWarning is not null
                ? $"Monitoring active (mDNS) — SSDP warning: {ssdpWarning}"
                : "Monitoring active — listening for mDNS and SSDP packets…";
        }
        catch (Exception ex)
        {
            _statusText.Text = $"Failed to start: {ex.Message}";
            await ShowInfoAsync(
                "Discovery Monitor",
                $"Failed to start monitor:\n\n{ex.Message}\n\nTip: UDP 5353 may already be in use by Windows mDNS/Bonjour. Try Administrator or a specific interface.");
            await StopMonitoringAsync();
        }
    }

    private async Task StopMonitoringAsync()
    {
        _elapsedTimer.Stop();
        _flushTimer.Stop();
        FlushPendingUi();

        if (_monitor is not null)
        {
            try { await _monitor.StopAsync(); }
            catch { /* ignore */ }
            _monitor.Dispose();
            _monitor = null;
        }

        if (_ssdpMonitor is not null)
        {
            try { await _ssdpMonitor.StopAsync(); }
            catch { /* ignore */ }
            _ssdpMonitor.Dispose();
            _ssdpMonitor = null;
        }

        _startStopButton.Content = "Start Monitor";
        _startStopButton.Background = Brush(0xFF, 0x10, 0x7C, 0x41);
        _interfaceCombo.IsEnabled = true;
        _statusText.Text = $"Monitoring stopped — captured {_totalPackets} packet(s)";
    }

    private void OnStatusChanged(object? sender, string status) =>
        _pendingStatus = status;

    private void OnPacketReceived(object? sender, MDnsPacketEventArgs e)
    {
        Interlocked.Increment(ref _totalPackets);
        if (e.IsMatterQuery)
            Interlocked.Increment(ref _pendingMatterCount);
        if (string.Equals(e.Protocol, DiscoveryServiceClassifier.ProtocolSsdp, StringComparison.Ordinal))
            Interlocked.Increment(ref _pendingSsdpCount);

        var query = !string.IsNullOrEmpty(e.QueryName)
            ? e.QueryName
            : e.DnsPacket?.Queries.Count > 0
                ? e.DnsPacket.Queries[0].Name
                : string.Empty;

        if (!string.IsNullOrEmpty(e.Detail) && string.IsNullOrEmpty(query))
            query = e.Detail;

        var serviceLabel = e.ServiceLabel;
        var packetType = !string.IsNullOrEmpty(serviceLabel) ? serviceLabel : e.Protocol;

        _pendingPackets.Enqueue(new PacketDisplayItem
        {
            Timestamp = e.Timestamp.ToLocalTime(),
            SourceIP = e.SourceIP,
            Protocol = e.Protocol,
            ServiceLabel = serviceLabel,
            PacketType = packetType,
            Query = query,
            FabricId = e.CompressedFabricId ?? string.Empty,
            PacketLength = e.PacketLength,
            IsMatter = e.IsMatterQuery
        });
    }

    private void OnBroadcastStormDetected(object? sender, BroadcastStormWarningEventArgs e)
    {
        _pendingStorms.Enqueue(new StormDisplayItem
        {
            Timestamp = e.Timestamp.ToLocalTime(),
            SourceIP = e.SourceIP,
            PacketsPerSecond = e.PacketsPerSecond,
            IsMatterRelated = e.IsMatterRelated,
            Protocol = e.Protocol,
            ServiceLabels = e.ServiceLabels.ToList(),
            WarningMessage = e.ToString()
        });
        _pendingStatus = $"STORM: {e.SourceIP} at {e.PacketsPerSecond:F2} pps";
        _stormSoundPending = true;
    }

    private void FlushPendingUi()
    {
        var changed = false;
        var addedPackets = 0;
        var useFullRebuild = NeedsFullVisibleRebuild();

        while (_pendingPackets.TryDequeue(out var packet))
        {
            _packetHistory.Add(packet);
            changed = true;
            if (!useFullRebuild && PassesPacketFilter(packet))
            {
                _packets.Add(packet);
                addedPackets++;
            }
        }

        while (_packetHistory.Count > 1000)
        {
            var removed = _packetHistory[0];
            _packetHistory.RemoveAt(0);
            if (!useFullRebuild)
                _packets.Remove(removed);
            changed = true;
        }

        var addedStormIps = 0;
        while (_pendingStorms.TryDequeue(out var storm))
        {
            _stormEvents.Add(storm);
            if (useFullRebuild)
            {
                UpsertStormSummary(storm);
            }
            else if (UpsertStormSummaryIncremental(storm))
            {
                addedStormIps++;
            }

            changed = true;
        }

        var matterDelta = Interlocked.Exchange(ref _pendingMatterCount, 0);
        if (matterDelta != 0)
            _matterPackets += matterDelta;

        var ssdpDelta = Interlocked.Exchange(ref _pendingSsdpCount, 0);
        if (ssdpDelta != 0)
            _ssdpPackets += ssdpDelta;

        if (_pendingStatus is not null)
        {
            _statusText.Text = _pendingStatus;
            _pendingStatus = null;
        }

        UpdateCounters();

        if (changed && useFullRebuild)
        {
            ApplyVisibleFilters(resetSearchIndex: false);
        }
        else
        {
            UpdateStormCountText();
            if (_autoScrollCheck.IsChecked == true)
            {
                if (addedPackets > 0 && _packets.Count > 0)
                    _packetsList.ScrollIntoView(_packets[^1]);
                if (addedStormIps > 0 && _stormSummaries.Count > 0)
                    _stormsList.ScrollIntoView(_stormSummaries[0]);
            }
        }

        if (_stormSoundPending)
        {
            _stormSoundPending = false;
            if (_playSoundCheck.IsChecked == true)
            {
                try { Console.Beep(880, 120); }
                catch { /* ignore */ }
            }
        }
    }

    private bool NeedsFullVisibleRebuild() =>
        GetActiveSearchTerm() is not null
        || _filterCombo.SelectedIndex != 0
        || !string.Equals(_packetSortKey, "Time", StringComparison.OrdinalIgnoreCase)
        || _packetSortAscending
        || !string.Equals(_stormSortKey, "LastSeen", StringComparison.OrdinalIgnoreCase)
        || _stormSortAscending;

    private bool UpsertStormSummaryIncremental(StormDisplayItem storm)
    {
        if (_stormByIp.TryGetValue(storm.SourceIP, out var existing))
        {
            existing.Apply(storm);
            _stormSummaries.Remove(existing);
            if (PassesStormFilter(existing))
                _stormSummaries.Insert(0, existing);
            return false;
        }

        var summary = new StormIpSummary(storm.SourceIP);
        summary.Apply(storm);
        _stormByIp[storm.SourceIP] = summary;
        if (!PassesStormFilter(summary))
            return false;

        _stormSummaries.Insert(0, summary);
        return true;
    }

    private void SortPacketsBy(string columnKey)
    {
        if (string.Equals(_packetSortKey, columnKey, StringComparison.OrdinalIgnoreCase))
            _packetSortAscending = !_packetSortAscending;
        else
        {
            _packetSortKey = columnKey;
            _packetSortAscending = columnKey is "Time" or "Size" ? false : true;
        }

        _packetsTable.SetSortState(_packetSortKey, _packetSortAscending);
        ApplyVisibleFilters(resetSearchIndex: false);
    }

    private void SortStormsBy(string columnKey)
    {
        if (string.Equals(_stormSortKey, columnKey, StringComparison.OrdinalIgnoreCase))
            _stormSortAscending = !_stormSortAscending;
        else
        {
            _stormSortKey = columnKey;
            _stormSortAscending = columnKey is "LastSeen" or "Events" or "Latest" or "Max" ? false : true;
        }

        _stormsTable.SetSortState(_stormSortKey, _stormSortAscending);
        ApplyVisibleFilters(resetSearchIndex: false);
    }

    private void ApplyVisibleFilters(bool resetSearchIndex)
    {
        var packets = OrderPackets(_packetHistory.Where(PassesPacketFilter));
        _packets.Clear();
        foreach (var packet in packets)
            _packets.Add(packet);

        var storms = OrderStorms(_stormByIp.Values.Where(PassesStormFilter));
        _stormSummaries.Clear();
        foreach (var summary in storms)
            _stormSummaries.Add(summary);

        UpdateStormCountText();
        RebuildSearchMatches(preserveIndex: !resetSearchIndex);
    }

    private IEnumerable<PacketDisplayItem> OrderPackets(IEnumerable<PacketDisplayItem> source) =>
        (_packetSortKey, _packetSortAscending) switch
        {
            ("SourceIP", true) => source.OrderBy(p => p.SourceIP, StringComparer.OrdinalIgnoreCase),
            ("SourceIP", false) => source.OrderByDescending(p => p.SourceIP, StringComparer.OrdinalIgnoreCase),
            ("Protocol", true) => source.OrderBy(p => p.Protocol, StringComparer.OrdinalIgnoreCase),
            ("Protocol", false) => source.OrderByDescending(p => p.Protocol, StringComparer.OrdinalIgnoreCase),
            ("Service", true) => source.OrderBy(p => p.PacketType, StringComparer.OrdinalIgnoreCase),
            ("Service", false) => source.OrderByDescending(p => p.PacketType, StringComparer.OrdinalIgnoreCase),
            ("Query", true) => source.OrderBy(p => p.Query, StringComparer.OrdinalIgnoreCase),
            ("Query", false) => source.OrderByDescending(p => p.Query, StringComparer.OrdinalIgnoreCase),
            ("Size", true) => source.OrderBy(p => p.PacketLength),
            ("Size", false) => source.OrderByDescending(p => p.PacketLength),
            ("Time", true) => source.OrderBy(p => p.Timestamp),
            _ => source.OrderByDescending(p => p.Timestamp)
        };

    private IEnumerable<StormIpSummary> OrderStorms(IEnumerable<StormIpSummary> source) =>
        (_stormSortKey, _stormSortAscending) switch
        {
            ("SourceIP", true) => source.OrderBy(s => s.SourceIP, StringComparer.OrdinalIgnoreCase),
            ("SourceIP", false) => source.OrderByDescending(s => s.SourceIP, StringComparer.OrdinalIgnoreCase),
            ("Events", true) => source.OrderBy(s => s.EventCount),
            ("Events", false) => source.OrderByDescending(s => s.EventCount),
            ("Latest", true) => source.OrderBy(s => s.LatestRate),
            ("Latest", false) => source.OrderByDescending(s => s.LatestRate),
            ("Max", true) => source.OrderBy(s => s.MaxRate),
            ("Max", false) => source.OrderByDescending(s => s.MaxRate),
            ("Protos", true) => source.OrderBy(s => s.ProtocolsText, StringComparer.OrdinalIgnoreCase),
            ("Protos", false) => source.OrderByDescending(s => s.ProtocolsText, StringComparer.OrdinalIgnoreCase),
            ("Services", true) => source.OrderBy(s => s.ServicesText, StringComparer.OrdinalIgnoreCase),
            ("Services", false) => source.OrderByDescending(s => s.ServicesText, StringComparer.OrdinalIgnoreCase),
            ("Warning", true) => source.OrderBy(s => s.WarningMessage, StringComparer.OrdinalIgnoreCase),
            ("Warning", false) => source.OrderByDescending(s => s.WarningMessage, StringComparer.OrdinalIgnoreCase),
            ("LastSeen", true) => source.OrderBy(s => s.LastSeen),
            _ => source.OrderByDescending(s => s.LastSeen)
        };

    private void RebuildSearchMatches(bool preserveIndex)
    {
        var term = GetActiveSearchTerm();
        var previous = preserveIndex && _currentSearchIndex >= 0 && _currentSearchIndex < _searchMatches.Count
            ? _searchMatches[_currentSearchIndex]
            : null;

        foreach (var packet in _packetHistory)
            packet.ClearSearchState();
        foreach (var storm in _stormByIp.Values)
            storm.ClearSearchState();

        _searchMatches.Clear();
        if (term is not null)
        {
            foreach (var packet in _packets)
            {
                packet.IsSearchMatch = true;
                _searchMatches.Add(packet);
            }

            foreach (var storm in _stormSummaries)
            {
                storm.IsSearchMatch = true;
                _searchMatches.Add(storm);
            }
        }

        if (term is null || _searchMatches.Count == 0)
        {
            _currentSearchIndex = -1;
        }
        else if (previous is not null)
        {
            var idx = _searchMatches.IndexOf(previous);
            _currentSearchIndex = idx >= 0 ? idx : 0;
        }
        else if (_currentSearchIndex < 0 || _currentSearchIndex >= _searchMatches.Count)
        {
            _currentSearchIndex = 0;
        }

        ApplyCurrentSearchHit(scrollIntoView: !preserveIndex && term is not null && _searchMatches.Count > 0);
        NotifyDiscoverySearchStatus();
    }

    private void NavigateSearch(int delta)
    {
        if (_searchMatches.Count == 0)
        {
            ApplyVisibleFilters(resetSearchIndex: true);
            if (_searchMatches.Count == 0) return;
        }

        if (_currentSearchIndex < 0)
            _currentSearchIndex = 0;
        else
            _currentSearchIndex = (_currentSearchIndex + delta + _searchMatches.Count) % _searchMatches.Count;

        ApplyCurrentSearchHit(scrollIntoView: true);
        NotifyDiscoverySearchStatus();
    }

    private void ApplyCurrentSearchHit(bool scrollIntoView)
    {
        for (var i = 0; i < _searchMatches.Count; i++)
        {
            var isCurrent = i == _currentSearchIndex;
            switch (_searchMatches[i])
            {
                case PacketDisplayItem packet:
                    packet.IsCurrentSearchHit = isCurrent;
                    break;
                case StormIpSummary storm:
                    storm.IsCurrentSearchHit = isCurrent;
                    break;
            }
        }

        if (!scrollIntoView || _currentSearchIndex < 0 || _currentSearchIndex >= _searchMatches.Count)
            return;

        var current = _searchMatches[_currentSearchIndex];
        if (current is PacketDisplayItem p)
        {
            _packetsList.SelectedItem = p;
            _packetsList.ScrollIntoView(p);
        }
        else if (current is StormIpSummary s)
        {
            _stormsList.SelectedItem = s;
            _stormsList.ScrollIntoView(s);
        }
    }

    private void NotifyDiscoverySearchStatus()
    {
        if (!_isDiscoveryActive || Application.Current is not App { MainWindow: MainWindow main })
            return;

        var term = GetActiveSearchTerm();
        if (term is null)
        {
            main.ClearDiscoverySearchOverride();
            return;
        }

        var status = _searchMatches.Count == 0
            ? "No matches"
            : _currentSearchIndex < 0
                ? $"{_searchMatches.Count} matches"
                : $"{_currentSearchIndex + 1} / {_searchMatches.Count}";

        main.SetDiscoverySearchOverride(status, _searchMatches.Count > 0);
    }

    private bool PassesPacketFilter(PacketDisplayItem packet) =>
        PassesProtocolFilter(packet.Protocol, packet.IsMatter) && PassesSearch(packet);

    private bool PassesStormFilter(StormIpSummary summary)
    {
        var protocolOk = _filterCombo.SelectedIndex switch
        {
            1 => summary.ProtocolsText.Contains(DiscoveryServiceClassifier.ProtocolMdns, StringComparison.OrdinalIgnoreCase),
            2 => summary.ProtocolsText.Contains(DiscoveryServiceClassifier.ProtocolSsdp, StringComparison.OrdinalIgnoreCase),
            3 => summary.IsMatterRelated ||
                 summary.ServicesText.Contains("Matter", StringComparison.OrdinalIgnoreCase),
            _ => true
        };
        return protocolOk && PassesSearch(summary);
    }

    private bool PassesProtocolFilter(string protocol, bool isMatter) =>
        _filterCombo.SelectedIndex switch
        {
            1 => string.Equals(protocol, DiscoveryServiceClassifier.ProtocolMdns, StringComparison.Ordinal),
            2 => string.Equals(protocol, DiscoveryServiceClassifier.ProtocolSsdp, StringComparison.Ordinal),
            3 => isMatter,
            _ => true
        };

    private bool PassesSearch(PacketDisplayItem packet)
    {
        var term = GetActiveSearchTerm();
        if (term is null) return true;

        return Contains(packet.SourceIP, term)
            || Contains(packet.Protocol, term)
            || Contains(packet.ServiceLabel, term)
            || Contains(packet.PacketType, term)
            || Contains(packet.Query, term)
            || Contains(packet.FabricId, term)
            || Contains(packet.TimeText, term)
            || Contains(packet.PacketLength.ToString(), term);
    }

    private bool PassesSearch(StormIpSummary summary)
    {
        var term = GetActiveSearchTerm();
        if (term is null) return true;

        return Contains(summary.SourceIP, term)
            || Contains(summary.ProtocolsText, term)
            || Contains(summary.ServicesText, term)
            || Contains(summary.WarningMessage, term)
            || Contains(summary.MatterText, term)
            || Contains(summary.TimeText, term)
            || Contains(summary.LatestRateText, term)
            || Contains(summary.MaxRateText, term)
            || Contains(summary.EventCount.ToString(), term);
    }

    private string? GetActiveSearchTerm()
    {
        var term = _scanner.SearchText?.Trim();
        return string.IsNullOrEmpty(term) ? null : term;
    }

    private static bool Contains(string? haystack, string term) =>
        !string.IsNullOrEmpty(haystack) &&
        haystack.Contains(term, StringComparison.OrdinalIgnoreCase);

    private void UpdateCounters()
    {
        _packetCountText.Text = $"Packets: {_totalPackets}";
        _matterCountText.Text = $"Matter: {_matterPackets}";
        _ssdpCountText.Text = $"SSDP: {_ssdpPackets}";
    }

    private void UpdateStormCountText()
    {
        var visibleIps = _stormSummaries.Count;
        var totalIps = _stormByIp.Count;
        var events = _stormEvents.Count;
        if (totalIps == 0)
        {
            _stormCountText.Text = "0 sources";
            return;
        }

        if (visibleIps == totalIps)
        {
            _stormCountText.Text =
                $"{visibleIps} source{(visibleIps == 1 ? "" : "s")} · {events} event{(events == 1 ? "" : "s")}";
        }
        else
        {
            _stormCountText.Text =
                $"{visibleIps} of {totalIps} sources · {events} event{(events == 1 ? "" : "s")}";
        }
    }

    private void UpsertStormSummary(StormDisplayItem storm)
    {
        if (_stormByIp.TryGetValue(storm.SourceIP, out var existing))
        {
            existing.Apply(storm);
            return;
        }

        var summary = new StormIpSummary(storm.SourceIP);
        summary.Apply(storm);
        _stormByIp[storm.SourceIP] = summary;
    }

    private void ClearHistory()
    {
        while (_pendingPackets.TryDequeue(out _)) { }
        while (_pendingStorms.TryDequeue(out _)) { }
        _packets.Clear();
        _packetHistory.Clear();
        _stormEvents.Clear();
        _stormSummaries.Clear();
        _stormByIp.Clear();
        _searchMatches.Clear();
        _currentSearchIndex = -1;
        _totalPackets = 0;
        _matterPackets = 0;
        _ssdpPackets = 0;
        _pendingMatterCount = 0;
        _pendingSsdpCount = 0;
        UpdateCounters();
        UpdateStormCountText();
        NotifyDiscoverySearchStatus();
        _statusText.Text = IsMonitoring
            ? "Monitoring active — packet history cleared"
            : "Ready — click Start Monitor to listen for mDNS and SSDP traffic";
    }

    private void OnListContainerContentChanging(ListViewBase sender, ContainerContentChangingEventArgs args)
    {
        if (args.ItemContainer is not ListViewItem container) return;
        if (container.ContextFlyout is not null) return;

        var menu = new MenuFlyout();
        menu.Opening += (s, _) =>
        {
            if (s is not MenuFlyout flyout) return;
            BuildRowContextMenu(flyout, container.Content ?? container.DataContext);
        };
        container.ContextFlyout = menu;

        container.DoubleTapped += (_, _) =>
        {
            var ip = GetSourceIp(container.Content ?? container.DataContext);
            var row = _scanner.FindDeviceByIp(ip);
            if (row is not null)
                ((MainWindow)((App)Application.Current).MainWindow!).NavigateToDeepInfo(row);
        };
    }

    private void BuildRowContextMenu(MenuFlyout menu, object? item)
    {
        menu.Items.Clear();

        var ip = GetSourceIp(item);
        if (string.IsNullOrWhiteSpace(ip))
        {
            menu.Items.Add(new MenuFlyoutItem { Text = "No source IP", IsEnabled = false });
            return;
        }

        var device = _scanner.FindDeviceByIp(ip);
        var packet = item as PacketDisplayItem;
        var stormSummary = item as StormIpSummary;

        if (device is not null)
        {
            var deepInfo = new MenuFlyoutItem { Text = "Open Deep Info" };
            deepInfo.Click += (_, _) =>
                ((MainWindow)((App)Application.Current).MainWindow!).NavigateToDeepInfo(device);
            menu.Items.Add(deepInfo);
            menu.Items.Add(new MenuFlyoutSeparator());
        }
        else
        {
            menu.Items.Add(new MenuFlyoutItem
            {
                Text = "Not in scan results",
                IsEnabled = false
            });
            menu.Items.Add(new MenuFlyoutSeparator());
        }

        if (stormSummary is not null)
        {
            var history = new MenuFlyoutItem
            {
                Text = $"Show storm history ({stormSummary.EventCount})…"
            };
            history.Click += (_, _) => _ = ShowStormHistoryAsync(stormSummary);
            menu.Items.Add(history);
            menu.Items.Add(new MenuFlyoutSeparator());
        }

        var copy = new MenuFlyoutSubItem { Text = "Copy" };
        AddCopyItem(copy, "Source IP", ip);
        if (device is not null)
        {
            AddCopyItem(copy, "Hostname", device.Hostname);
            AddCopyItem(copy, "MAC Address", device.MACAddress);
            AddCopyItem(copy, "Vendor", device.Vendor);
            AddCopyItem(copy, "Open Ports", device.OpenPorts);
            AddCopyItem(copy, "IPv6 Address", device.IPv6Address);
        }
        if (packet is not null)
        {
            AddCopyItem(copy, "Protocol", packet.Protocol);
            AddCopyItem(copy, "Service", packet.ServiceLabel);
            AddCopyItem(copy, "Query", packet.Query);
            if (!string.IsNullOrEmpty(packet.FabricId))
                AddCopyItem(copy, "Fabric ID", packet.FabricId);
            AddCopyItem(copy, "Packet Type", packet.PacketType);
        }
        if (stormSummary is not null)
        {
            AddCopyItem(copy, "Protocols", stormSummary.ProtocolsText);
            AddCopyItem(copy, "Services", stormSummary.ServicesText);
            AddCopyItem(copy, "Event Count", stormSummary.EventCount.ToString());
            AddCopyItem(copy, "Latest Rate", stormSummary.LatestRateText);
            AddCopyItem(copy, "Max Rate", stormSummary.MaxRateText);
            AddCopyItem(copy, "Latest Warning", stormSummary.WarningMessage);
        }
        menu.Items.Add(copy);

        var ports = device is not null ? ParseOpenPorts(device.OpenPorts) : new List<int>();

        if (ports.Count > 0)
        {
            var browse = new MenuFlyoutSubItem { Text = "Browse" };
            foreach (var port in ports)
            {
                var scheme = port is 443 or 8443 or 9443 ? "https" : "http";
                var url = $"{scheme}://{ip}:{port}";
                var browseItem = new MenuFlyoutItem { Text = $":{port}  ({scheme})", Tag = url };
                browseItem.Click += (s, _) =>
                {
                    if (s is MenuFlyoutItem mfi && mfi.Tag is string destUrl)
                        OpenUrl(destUrl);
                };
                browse.Items.Add(browseItem);
            }
            menu.Items.Add(browse);
        }

        var shell = new MenuFlyoutSubItem { Text = "Shell" };
        if (ports.Contains(22))
        {
            var ssh = new MenuFlyoutItem { Text = $"SSH  ({ip}:22)" };
            ssh.Click += (_, _) => _ = PromptSshUsernameAndLaunchAsync(ip);
            shell.Items.Add(ssh);
        }
        if (ports.Contains(3389))
        {
            var rdp = new MenuFlyoutItem { Text = $"RDP  ({ip}:3389)" };
            rdp.Click += (_, _) => OpenRdp(ip);
            shell.Items.Add(rdp);
        }
        var otherPorts = ports.Where(p => p is not 22 and not 3389).ToList();
        if (otherPorts.Count > 0 && shell.Items.Count > 0)
            shell.Items.Add(new MenuFlyoutSeparator());
        foreach (var port in otherPorts)
        {
            var p = port;
            var shellItem = new MenuFlyoutItem { Text = $":{p}  ({ip}:{p})" };
            shellItem.Click += (_, _) => OpenShell(null, ip, p);
            shell.Items.Add(shellItem);
        }
        if (shell.Items.Count == 0)
        {
            var bare = new MenuFlyoutItem { Text = $"Terminal → {ip}" };
            bare.Click += (_, _) => OpenShell(null, ip, 0);
            shell.Items.Add(bare);
        }
        menu.Items.Add(shell);
    }

    private static string? GetSourceIp(object? item) => item switch
    {
        PacketDisplayItem p => p.SourceIP,
        StormIpSummary s => s.SourceIP,
        StormDisplayItem e => e.SourceIP,
        _ => null
    };

    private static void AddCopyItem(MenuFlyoutSubItem parent, string label, string? value)
    {
        var item = new MenuFlyoutItem
        {
            Text = label,
            IsEnabled = !string.IsNullOrEmpty(value)
        };
        item.Click += (_, _) =>
        {
            try
            {
                var package = new Windows.ApplicationModel.DataTransfer.DataPackage();
                package.SetText(value ?? "");
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(package);
                Windows.ApplicationModel.DataTransfer.Clipboard.Flush();
            }
            catch { /* ignore */ }
        };
        parent.Items.Add(item);
    }

    private static List<int> ParseOpenPorts(string? portsText)
    {
        if (string.IsNullOrWhiteSpace(portsText))
            return new List<int>();

        return portsText
            .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => int.TryParse(x.Trim(), out var p) ? p : -1)
            .Where(p => p is >= 1 and <= 65535)
            .Distinct()
            .OrderBy(p => p)
            .ToList();
    }

    private static void OpenUrl(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch { /* ignore */ }
    }

    private static void OpenRdp(string ip)
    {
        try { Process.Start(new ProcessStartInfo("mstsc", $"/v:{ip}") { UseShellExecute = true }); }
        catch { /* ignore */ }
    }

    private static void OpenShell(string? protocol, string ip, int port)
    {
        try
        {
            string cmd = protocol switch
            {
                "ssh" => $"ssh {ip}",
                _ => port > 0 ? $"# {ip}:{port}" : $"# {ip}",
            };

            if (TryLaunch("wt.exe", $"new-tab -- powershell -NoExit -Command \"{cmd}\"")) return;
            if (TryLaunch("powershell.exe", $"-NoExit -Command \"{cmd}\"")) return;
            TryLaunch("cmd.exe", $"/k echo {cmd}");
        }
        catch { /* ignore */ }
    }

    private static bool TryLaunch(string exe, string args)
    {
        try
        {
            Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true });
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task PromptSshUsernameAndLaunchAsync(string ip)
    {
        try
        {
            var textBox = new TextBox
            {
                PlaceholderText = "e.g. root or admin",
                Width = 240,
                HorizontalAlignment = HorizontalAlignment.Stretch
            };

            var dialog = new ContentDialog
            {
                Title = "Enter SSH Username",
                Content = new StackPanel
                {
                    Spacing = 8,
                    Children =
                    {
                        new TextBlock { Text = $"Connect to {ip} via SSH. Please enter the SSH username:" },
                        textBox
                    }
                },
                PrimaryButtonText = "Connect",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = XamlRoot
            };

            dialog.Resources["ContentDialogBackground"] = Brush(0xFF, 0x1A, 0x1B, 0x1E);
            dialog.Resources["ContentDialogBorderBrush"] = Brush(0xFF, 0x2A, 0x2A, 0x2F);

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                var username = textBox.Text.Trim();
                var cmd = string.IsNullOrEmpty(username) ? $"ssh {ip}" : $"ssh {username}@{ip}";
                if (TryLaunch("wt.exe", $"new-tab -- powershell -NoExit -Command \"{cmd}\"")) return;
                if (TryLaunch("powershell.exe", $"-NoExit -Command \"{cmd}\"")) return;
                TryLaunch("cmd.exe", $"/k echo {cmd}");
            }
        }
        catch
        {
            OpenShell("ssh", ip, 22);
        }
    }

    private async Task ExportAsync()
    {
        if (_packets.Count == 0 && _stormEvents.Count == 0)
        {
            await ShowInfoAsync("Export", "No data to export yet.");
            return;
        }

        try
        {
            var picker = new FileSavePicker();
            var mainWindow = ((App)Application.Current).MainWindow;
            if (mainWindow is not null)
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(mainWindow));

            picker.SuggestedStartLocation = PickerLocationId.DocumentsLibrary;
            picker.FileTypeChoices.Add("CSV Files", new List<string> { ".csv" });
            picker.SuggestedFileName = $"discovery-monitor-{DateTime.Now:yyyyMMdd-HHmmss}";

            var file = await picker.PickSaveFileAsync();
            if (file is null) return;

            await using var stream = await file.OpenStreamForWriteAsync();
            stream.SetLength(0);
            await using var writer = new StreamWriter(stream);

            await writer.WriteLineAsync("=== Discovery Packets ===");
            await writer.WriteLineAsync("Time,Source IP,Protocol,Service,Query,Fabric ID,Size");
            foreach (var p in _packets)
            {
                await writer.WriteLineAsync(
                    $"{p.Timestamp:yyyy-MM-dd HH:mm:ss.fff},{p.SourceIP},{p.Protocol},\"{p.ServiceLabel}\",\"{p.Query}\",{p.FabricId},{p.PacketLength}");
            }

            await writer.WriteLineAsync();
            await writer.WriteLineAsync("=== Broadcast Storm Events ===");
            await writer.WriteLineAsync("Time,Source IP,Protocol,Services,Packets/Sec,Matter Related,Warning");
            foreach (var s in _stormEvents)
            {
                await writer.WriteLineAsync(
                    $"{s.Timestamp:yyyy-MM-dd HH:mm:ss.fff},{s.SourceIP},{s.Protocol},\"{s.ServicesText}\",{s.PacketsPerSecond:F2},{(s.IsMatterRelated ? "Yes" : "No")},\"{s.WarningMessage}\"");
            }

            _statusText.Text = $"Exported {_packets.Count} packet(s) and {_stormEvents.Count} storm event(s)";
        }
        catch (Exception ex)
        {
            await ShowInfoAsync("Export failed", ex.Message);
        }
    }

    private async Task ShowStormHistoryAsync(StormIpSummary summary)
    {
        var list = new ListView
        {
            ItemsSource = summary.Events.OrderByDescending(e => e.Timestamp).ToList(),
            MaxHeight = 360,
            SelectionMode = ListViewSelectionMode.None
        };
        list.ItemTemplate = (DataTemplate)Microsoft.UI.Xaml.Markup.XamlReader.Load(
            """
            <DataTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation">
              <Grid ColumnSpacing="10" Padding="4,3">
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="90"/>
                  <ColumnDefinition Width="90"/>
                  <ColumnDefinition Width="50"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <TextBlock Grid.Column="0" Text="{Binding TimeText}" FontSize="12" Opacity="0.85"/>
                <TextBlock Grid.Column="1" Text="{Binding RateText}" FontSize="12"/>
                <TextBlock Grid.Column="2" Text="{Binding MatterText}" FontSize="12"/>
                <TextBlock Grid.Column="3" Text="{Binding WarningMessage}" FontSize="12" TextWrapping="Wrap"/>
              </Grid>
            </DataTemplate>
            """);

        var dialog = new ContentDialog
        {
            Title = $"Storm history — {summary.SourceIP}",
            Content = new StackPanel
            {
                Spacing = 8,
                Children =
                {
                    new TextBlock
                    {
                        Text = $"{summary.EventCount} event(s) · latest {summary.LatestRateText} · max {summary.MaxRateText}",
                        Opacity = 0.8,
                        TextWrapping = TextWrapping.Wrap
                    },
                    list
                }
            },
            CloseButtonText = "Close",
            XamlRoot = XamlRoot,
            DefaultButton = ContentDialogButton.Close
        };
        dialog.Resources["ContentDialogBackground"] = Brush(0xFF, 0x1A, 0x1B, 0x1E);
        dialog.Resources["ContentDialogBorderBrush"] = Brush(0xFF, 0x2A, 0x2A, 0x2F);
        if (dialog.XamlRoot is null) return;
        await dialog.ShowAsync();
    }

    private async Task ShowInfoAsync(string title, string message)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = message,
            CloseButtonText = "OK",
            XamlRoot = XamlRoot
        };
        if (dialog.XamlRoot is null) return;
        await dialog.ShowAsync();
    }

    private Border CreateVerticalSplitter()
    {
        var grip = new Border
        {
            Height = 8,
            Background = Brush(0x00, 0x00, 0x00, 0x00),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch
        };
        ToolTipService.SetToolTip(grip, "Drag to resize packets / storms");

        var line = new Border
        {
            Height = 2,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            Margin = new Thickness(24, 0, 24, 0),
            Background = Brush(0x55, 0x8D, 0x96, 0xA4),
            CornerRadius = new CornerRadius(1)
        };
        grip.Child = line;

        grip.PointerEntered += (_, _) =>
        {
            line.Background = Brush(0xBB, 0x4A, 0x8D, 0xF7);
            line.Height = 3;
        };
        grip.PointerExited += (_, _) =>
        {
            if (_isResizingSplit) return;
            line.Background = Brush(0x55, 0x8D, 0x96, 0xA4);
            line.Height = 2;
        };

        grip.PointerPressed += (s, e) =>
        {
            if (_splitHost is null || _packetsRow is null) return;
            _isResizingSplit = true;
            _resizeStartY = e.GetCurrentPoint(_splitHost).Position.Y;
            _packetsStartHeight = _packetsRow.ActualHeight > 0
                ? _packetsRow.ActualHeight
                : Math.Max(120, _splitHost.ActualHeight * 0.66);
            grip.CapturePointer(e.Pointer);
            e.Handled = true;
        };

        grip.PointerMoved += (s, e) =>
        {
            if (!_isResizingSplit || _splitHost is null || _packetsRow is null || _stormsRow is null)
                return;

            var y = e.GetCurrentPoint(_splitHost).Position.Y;
            var delta = y - _resizeStartY;
            var available = Math.Max(240, _splitHost.ActualHeight - 8);
            var minPane = 120.0;
            var nextPackets = Math.Clamp(_packetsStartHeight + delta, minPane, available - minPane);
            _packetsRow.Height = new GridLength(nextPackets);
            _stormsRow.Height = new GridLength(available - nextPackets);
            e.Handled = true;
        };

        void EndResize(PointerRoutedEventArgs e)
        {
            _isResizingSplit = false;
            line.Background = Brush(0x55, 0x8D, 0x96, 0xA4);
            line.Height = 2;
            grip.ReleasePointerCapture(e.Pointer);
            e.Handled = true;
        }

        grip.PointerReleased += (s, e) => EndResize(e);
        grip.PointerCanceled += (s, e) => EndResize(e);

        Grid.SetRow(grip, 1);
        return grip;
    }

    private static Border Card(Thickness margin) => new()
    {
        Margin = margin,
        CornerRadius = new CornerRadius(10),
        BorderThickness = new Thickness(1),
        BorderBrush = Brush(0xFF, 0x2A, 0x2A, 0x2F),
        Background = Brush(0xFF, 0x15, 0x15, 0x17)
    };

    private static Border SectionHeader(string title, TextBlock? trailing)
    {
        var grid = new Grid { Padding = new Thickness(12, 8, 12, 8) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.Children.Add(new TextBlock
        {
            Text = title,
            FontWeight = FontWeights.SemiBold,
            FontSize = 13
        });
        if (trailing is not null)
        {
            Grid.SetColumn(trailing, 1);
            grid.Children.Add(trailing);
        }

        return new Border
        {
            BorderBrush = Brush(0xFF, 0x2A, 0x2A, 0x2F),
            BorderThickness = new Thickness(0, 0, 0, 1),
            Background = Brush(0xFF, 0x1A, 0x1B, 0x1E),
            Child = grid
        };
    }

    private static SolidColorBrush Brush(byte a, byte r, byte g, byte b) =>
        new(Windows.UI.Color.FromArgb(a, r, g, b));

    private sealed class InterfaceItem
    {
        public InterfaceItem(string label, string? address)
        {
            Label = label;
            Address = address;
        }

        public string Label { get; }
        public string? Address { get; }
    }

    private sealed class PacketDisplayItem : INotifyPropertyChanged
    {
        private static readonly SolidColorBrush TransparentBrush = Brush(0x00, 0x00, 0x00, 0x00);
        private static readonly SolidColorBrush SearchMatchBrush = Brush(0x22, 0x2E, 0x7D, 0xFF);
        private static readonly SolidColorBrush SearchCurrentBrush = Brush(0x66, 0x2E, 0x7D, 0xFF);
        private static readonly SolidColorBrush SearchMatchBorderBrush = Brush(0x44, 0x8C, 0xA8, 0xFF);
        private static readonly SolidColorBrush SearchCurrentBorderBrush = Brush(0xCC, 0x8C, 0xA8, 0xFF);

        private bool _isSearchMatch;
        private bool _isCurrentSearchHit;

        public event PropertyChangedEventHandler? PropertyChanged;

        public DateTime Timestamp { get; set; }
        public string TimeText => Timestamp.ToString("HH:mm:ss.fff");
        public string SourceIP { get; set; } = "";
        public string Protocol { get; set; } = "";
        public string ServiceLabel { get; set; } = "";
        public string PacketType { get; set; } = "";
        public string Query { get; set; } = "";
        public string FabricId { get; set; } = "";
        public int PacketLength { get; set; }
        public bool IsMatter { get; set; }

        public bool IsSearchMatch
        {
            get => _isSearchMatch;
            set
            {
                if (_isSearchMatch == value) return;
                _isSearchMatch = value;
                OnPropertyChanged();
                RaiseSearchChromeChanged();
            }
        }

        public bool IsCurrentSearchHit
        {
            get => _isCurrentSearchHit;
            set
            {
                if (_isCurrentSearchHit == value) return;
                _isCurrentSearchHit = value;
                OnPropertyChanged();
                RaiseSearchChromeChanged();
            }
        }

        public SolidColorBrush SearchRowBackground =>
            IsCurrentSearchHit ? SearchCurrentBrush :
            IsSearchMatch ? SearchMatchBrush :
            TransparentBrush;

        public SolidColorBrush SearchRowBorderBrush =>
            IsCurrentSearchHit ? SearchCurrentBorderBrush :
            IsSearchMatch ? SearchMatchBorderBrush :
            TransparentBrush;

        public void ClearSearchState()
        {
            IsSearchMatch = false;
            IsCurrentSearchHit = false;
        }

        private void RaiseSearchChromeChanged()
        {
            OnPropertyChanged(nameof(SearchRowBackground));
            OnPropertyChanged(nameof(SearchRowBorderBrush));
        }

        private void OnPropertyChanged([CallerMemberName] string? name = null) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    private sealed class StormDisplayItem
    {
        public DateTime Timestamp { get; set; }
        public string TimeText => Timestamp.ToString("HH:mm:ss.fff");
        public string SourceIP { get; set; } = "";
        public double PacketsPerSecond { get; set; }
        public string RateText => $"{PacketsPerSecond:F2} pps";
        public bool IsMatterRelated { get; set; }
        public string MatterText => IsMatterRelated ? "Yes" : "No";
        public string Protocol { get; set; } = "";
        public List<string> ServiceLabels { get; set; } = new();
        public string ServicesText => ServiceLabels.Count > 0
            ? string.Join(", ", ServiceLabels)
            : "";
        public string WarningMessage { get; set; } = "";
    }

    /// <summary>One visible row per noisy IP; keeps full event history underneath.</summary>
    private sealed class StormIpSummary : INotifyPropertyChanged
    {
        private static readonly SolidColorBrush TransparentBrush = Brush(0x00, 0x00, 0x00, 0x00);
        private static readonly SolidColorBrush SearchMatchBrush = Brush(0x22, 0x2E, 0x7D, 0xFF);
        private static readonly SolidColorBrush SearchCurrentBrush = Brush(0x66, 0x2E, 0x7D, 0xFF);
        private static readonly SolidColorBrush SearchMatchBorderBrush = Brush(0x44, 0x8C, 0xA8, 0xFF);
        private static readonly SolidColorBrush SearchCurrentBorderBrush = Brush(0xCC, 0x8C, 0xA8, 0xFF);

        private int _eventCount;
        private DateTime _lastSeen;
        private double _latestRate;
        private double _maxRate;
        private bool _isMatterRelated;
        private string _warningMessage = "";
        private string _protocolsText = "";
        private string _servicesText = "";
        private bool _isSearchMatch;
        private bool _isCurrentSearchHit;
        private readonly HashSet<string> _protocols = new(StringComparer.Ordinal);
        private readonly HashSet<string> _serviceLabels = new(StringComparer.Ordinal);

        public StormIpSummary(string sourceIp) => SourceIP = sourceIp;

        public event PropertyChangedEventHandler? PropertyChanged;

        public string SourceIP { get; }
        public List<StormDisplayItem> Events { get; } = new();

        public int EventCount
        {
            get => _eventCount;
            private set { if (_eventCount != value) { _eventCount = value; OnPropertyChanged(); } }
        }

        public DateTime LastSeen
        {
            get => _lastSeen;
            private set { if (_lastSeen != value) { _lastSeen = value; OnPropertyChanged(); OnPropertyChanged(nameof(TimeText)); } }
        }

        public string TimeText => LastSeen == default ? "—" : LastSeen.ToString("HH:mm:ss.fff");

        public double LatestRate
        {
            get => _latestRate;
            private set { if (Math.Abs(_latestRate - value) > 0.0001) { _latestRate = value; OnPropertyChanged(); OnPropertyChanged(nameof(LatestRateText)); } }
        }

        public string LatestRateText => $"{LatestRate:F2} pps";

        public double MaxRate
        {
            get => _maxRate;
            private set { if (Math.Abs(_maxRate - value) > 0.0001) { _maxRate = value; OnPropertyChanged(); OnPropertyChanged(nameof(MaxRateText)); } }
        }

        public string MaxRateText => $"{MaxRate:F2} pps";

        public bool IsMatterRelated
        {
            get => _isMatterRelated;
            private set { if (_isMatterRelated != value) { _isMatterRelated = value; OnPropertyChanged(); OnPropertyChanged(nameof(MatterText)); } }
        }

        public string MatterText => IsMatterRelated ? "Yes" : "No";

        public string ProtocolsText
        {
            get => _protocolsText;
            private set
            {
                if (_protocolsText != value)
                {
                    _protocolsText = value;
                    OnPropertyChanged();
                }
            }
        }

        public string ServicesText
        {
            get => _servicesText;
            private set
            {
                if (_servicesText != value)
                {
                    _servicesText = value;
                    OnPropertyChanged();
                }
            }
        }

        public string WarningMessage
        {
            get => _warningMessage;
            private set { if (_warningMessage != value) { _warningMessage = value; OnPropertyChanged(); } }
        }

        public bool IsSearchMatch
        {
            get => _isSearchMatch;
            set
            {
                if (_isSearchMatch == value) return;
                _isSearchMatch = value;
                OnPropertyChanged();
                RaiseSearchChromeChanged();
            }
        }

        public bool IsCurrentSearchHit
        {
            get => _isCurrentSearchHit;
            set
            {
                if (_isCurrentSearchHit == value) return;
                _isCurrentSearchHit = value;
                OnPropertyChanged();
                RaiseSearchChromeChanged();
            }
        }

        public SolidColorBrush SearchRowBackground =>
            IsCurrentSearchHit ? SearchCurrentBrush :
            IsSearchMatch ? SearchMatchBrush :
            TransparentBrush;

        public SolidColorBrush SearchRowBorderBrush =>
            IsCurrentSearchHit ? SearchCurrentBorderBrush :
            IsSearchMatch ? SearchMatchBorderBrush :
            TransparentBrush;

        public void ClearSearchState()
        {
            IsSearchMatch = false;
            IsCurrentSearchHit = false;
        }

        public void Apply(StormDisplayItem storm)
        {
            Events.Add(storm);
            EventCount = Events.Count;
            LastSeen = storm.Timestamp;
            LatestRate = storm.PacketsPerSecond;
            if (storm.PacketsPerSecond > MaxRate)
                MaxRate = storm.PacketsPerSecond;
            if (storm.IsMatterRelated)
                IsMatterRelated = true;
            if (!string.IsNullOrEmpty(storm.Protocol))
                _protocols.Add(storm.Protocol);
            foreach (var label in storm.ServiceLabels)
            {
                if (!string.IsNullOrEmpty(label))
                    _serviceLabels.Add(label);
            }

            ProtocolsText = string.Join(", ", _protocols.OrderBy(x => x, StringComparer.Ordinal));
            ServicesText = string.Join(", ", _serviceLabels.OrderBy(x => x, StringComparer.Ordinal));
            WarningMessage = storm.WarningMessage;
        }

        private void RaiseSearchChromeChanged()
        {
            OnPropertyChanged(nameof(SearchRowBackground));
            OnPropertyChanged(nameof(SearchRowBorderBrush));
        }

        private void OnPropertyChanged([CallerMemberName] string? name = null) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
