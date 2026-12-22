using System.Collections.ObjectModel;
using System.Linq;
using System.Text;
using NetworkScanner.Core;
using NetworkScanner.Common;
using NetworkScanner.Models;
using NetworkScanner.Services;
using Microsoft.UI.Dispatching;
using System.Net;
using System.Net.Sockets;

namespace NetworkScanner.ViewModels;

public enum ScanLifecycleState
{
    Idle,
    Scanning,
    Cancelling,
    Completed,
    Cancelled,
    Faulted
}

public class ScannerViewModel : ObservableObject
{
    public event Func<object, SaveFileEventArgs, Task>? SaveFileRequested;

    private readonly Random _random = new();
    private readonly ObservableCollection<string> _scanStateTransitions = new();
    private readonly IScannerBackend _backend;
    private readonly DispatcherQueue? _dispatcherQueue;
    private DispatcherQueueTimer? _resultsRefreshTimer;
    private readonly SemaphoreSlim _persistGate = new(1, 1);
    private readonly DatabaseService _dbService;
    private readonly HashSet<string> _resultIPIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _resultMacIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ScanResultRow> _allResults = new();
    private CancellationTokenSource? _scanCts;

    private string _ipRanges = string.Empty;
    private string _ports = "80";
    private string _deepScanPorts = "22,80,443,8080-8090";
    private string _statusText = "Ready";
    private string _searchText = string.Empty;
    private string _scanButtonText = "Scan";
    private bool _isScanning;
    private ScanLifecycleState _scanState = ScanLifecycleState.Idle;
    private bool _isSearching;
    private bool _showFindPanel;
    private string _mockActionLog = "No action yet.";
    private string _appThemeMode = "Use system theme";
    private ScanResultRow? _selectedResult;
    private string _sortColumn = "IPAddress";
    private bool _sortAscending = true;
    private string _lastBackendStatus = "Ready";
    private readonly List<ScanResultRow> _searchMatches = new();
    private DispatcherQueueTimer? _searchHighlightTimer;
    private const int SearchHighlightDebounceMs = 150;

    private readonly string _settingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NetworkScanner",
        "scope-settings-winui.json"
    );

    public ScannerViewModel()
    {
        _backend = ScannerBackendFactory.Create();
        _dispatcherQueue = DispatcherQueue.GetForCurrentThread();
        if (_dispatcherQueue is not null)
        {
            _searchHighlightTimer = _dispatcherQueue.CreateTimer();
            _searchHighlightTimer.Interval = TimeSpan.FromMilliseconds(SearchHighlightDebounceMs);
            _searchHighlightTimer.IsRepeating = false;
            _searchHighlightTimer.Tick += (_, _) => ApplySearchHighlights();
        }

        PopulateNetworkRanges();
        LoadSettings();
        _dbService = new DatabaseService();
        _ = _dbService.InitializeAsync();
        Results = new ObservableCollection<ScanResultRow>();
        ScanStateTransitions = new ReadOnlyObservableCollection<string>(_scanStateTransitions);
        ColumnSettings = new ObservableCollection<ColumnSetting>
        {
            new() { Key = "Online", Header = "Online" },
            new() { Key = "State", Header = "State" },
            new() { Key = "CustomName", Header = "Custom Name" },
            new() { Key = "FirstSeen", Header = "First Seen" },
            new() { Key = "LastSeen", Header = "Last Seen" },
            new() { Key = "IPAddress", Header = "IP Address" },
            new() { Key = "Hostname", Header = "Hostname" },
            new() { Key = "MACAddress", Header = "MAC Address" },
            new() { Key = "Vendor", Header = "Vendor" },
            new() { Key = "OpenPorts", Header = "Open Ports" },
            new() { Key = "IPv6Address", Header = "IPv6 Address" }
        };

        StartStopScanCommand = new RelayCommand(async () => await StartStopScanAsync());
        ClearCommand = new RelayCommand(ClearResults);
        ExportCommand = new RelayCommand(async () => await ExportCsvAsync());
        ToggleFindCommand = new RelayCommand(ToggleSearchState);
        FindNextCommand = new RelayCommand(FindNext);
        FindPreviousCommand = new RelayCommand(FindPrevious);

        CopyFieldCommand = new RelayCommand(ExecuteCopyField);
        BrowsePortCommand = new RelayCommand(ExecuteBrowsePort);
        ShellCommand = new RelayCommand(ExecuteShell);

        if (string.Equals(_backend.Name, "Mock", StringComparison.OrdinalIgnoreCase))
        {
            LoadMockCachedDevices();
        }
        else
        {
            _ = LoadCachedDevicesAsync();
        }
        ApplySortColumnHighlights();
        RefreshStatus();
        _ = OuiTable.UpdateAsync();

        PropertyChanged += (s, e) =>
        {
            if (e.PropertyName is nameof(IPRanges) or nameof(Ports) or nameof(DeepScanPorts) or nameof(ScanIPv6) or nameof(ShowOffline) or nameof(ShowCached) or nameof(PeriodicScanEnabled) or nameof(PeriodicScanIntervalMinutes)
                or nameof(ResolveDns) or nameof(LookupMac) or nameof(LookupVendor) or nameof(ScanIPv4) or nameof(PingTimeoutMs) or nameof(PortTimeoutMs) or nameof(PlayCompleteSound) or nameof(PlayStoppedSound))
            {
                SaveSettings();
            }
            if (e.PropertyName is nameof(ShowOffline) or nameof(ShowCached) or nameof(IPRanges))
            {
                RunOnUi(RefreshFilteredResults);
            }
        };
    }

    private bool _useRouterSnmp = true;
    private string _snmpCommunity = "public";
    private string _routerAddress = string.Empty;

    public bool UseRouterSnmp
    {
        get => _useRouterSnmp;
        set { if (_useRouterSnmp != value) { _useRouterSnmp = value; SaveSettings(); } }
    }

    public string SnmpCommunity
    {
        get => _snmpCommunity;
        set { if (_snmpCommunity != value) { _snmpCommunity = value; SaveSettings(); } }
    }

    public string RouterAddress
    {
        get => _routerAddress;
        set { if (_routerAddress != value) { _routerAddress = value; SaveSettings(); } }
    }

    public string UniFiAddress { get; private set; } = string.Empty;
    public string UniFiFingerprint { get; private set; } = string.Empty;

    /// <summary>Saves the gateway address and the certificate the user trusts (not the API key).</summary>
    public void SetUniFiGateway(string address, string fingerprint)
    {
        UniFiAddress = address;
        UniFiFingerprint = fingerprint;
        SaveSettings();
    }

    public void RefreshScopeFilters() => RefreshFilteredResults();

    public ScanResultRow? FindDeviceByIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return null;
        return _allResults.FirstOrDefault(r =>
            string.Equals(r.IPAddress, ip, StringComparison.OrdinalIgnoreCase));
    }

    public ObservableCollection<string> DetectedRanges { get; } = new();
    public ObservableCollection<ScanResultRow> Results { get; }
    public ObservableCollection<ScanResultRow> DeepInfoDevices { get; } = new();

    public int DeepInfoListVersion { get; private set; }
    public ObservableCollection<ColumnSetting> ColumnSettings { get; }
    public ReadOnlyObservableCollection<string> ScanStateTransitions { get; }

    public RelayCommand StartStopScanCommand { get; }
    public RelayCommand ClearCommand { get; }
    public RelayCommand ExportCommand { get; }
    public RelayCommand ToggleFindCommand { get; }
    public RelayCommand FindNextCommand { get; }
    public RelayCommand FindPreviousCommand { get; }
    public RelayCommand CopyFieldCommand { get; }
    public RelayCommand BrowsePortCommand { get; }
    public RelayCommand ShellCommand { get; }

    public string IPRanges
    {
        get => _ipRanges;
        set => SetProperty(ref _ipRanges, value);
    }

    public string Ports
    {
        get => _ports;
        set => SetProperty(ref _ports, value);
    }

    /// <summary>Ports string used by Deep Info "Scan Ports" (persisted across scans and navigation).</summary>
    public string DeepScanPorts
    {
        get => _deepScanPorts;
        set => SetProperty(ref _deepScanPorts, value);
    }

    public string StatusText
    {
        get => _statusText;
        set => SetProperty(ref _statusText, value);
    }

    private PortProgress? _scanProgress;
    private int _liveCount;
    private int _cachedCount;
    private int _totalCount;

    /// <summary>The port scan's figures, or null before its size is known.</summary>
    public PortProgress? ScanProgress
    {
        get => _scanProgress;
        set => SetProperty(ref _scanProgress, value);
    }

    public int LiveCount
    {
        get => _liveCount;
        private set => SetProperty(ref _liveCount, value);
    }

    public int CachedCount
    {
        get => _cachedCount;
        private set => SetProperty(ref _cachedCount, value);
    }

    public int TotalCount
    {
        get => _totalCount;
        private set => SetProperty(ref _totalCount, value);
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (SetProperty(ref _searchText, value))
            {
                CurrentSearchIndex = -1;
                SelectedResult = null;
                ScheduleSearchHighlights();
            }
        }
    }

    public bool ShowFindPanel
    {
        get => _showFindPanel;
        set => SetProperty(ref _showFindPanel, value);
    }

    public bool IsSearching
    {
        get => _isSearching;
        set
        {
            if (SetProperty(ref _isSearching, value))
            {
                RaisePropertyChanged(nameof(SearchButtonText));
                RaisePropertyChanged(nameof(SearchStatusText));
                RaisePropertyChanged(nameof(SearchMatchCount));
                RaisePropertyChanged(nameof(CanNavigateSearch));
            }
        }
    }

    public string SearchButtonText => IsSearching ? "Cancel" : "Search";

    public string ScanButtonText
    {
        get => _scanButtonText;
        set => SetProperty(ref _scanButtonText, value);
    }

    public ScanLifecycleState ScanState
    {
        get => _scanState;
        private set => SetProperty(ref _scanState, value);
    }
    public bool IsScanning
    {
        get => _isScanning;
        set
        {
            if (SetProperty(ref _isScanning, value))
            {
                RaisePropertyChanged(nameof(ScanActivityLabel));
            }
        }
    }

    public string ScanActivityLabel => IsScanning ? "Scanning" : "Stopped";

    public string MockActionLog
    {
        get => _mockActionLog;
        set => SetProperty(ref _mockActionLog, value);
    }

    public string AppThemeMode
    {
        get => _appThemeMode;
        set => SetProperty(ref _appThemeMode, value);
    }

    public ScanResultRow? SelectedResult
    {
        get => _selectedResult;
        set
        {
            if (ReferenceEquals(_selectedResult, value)) return;

            var previous = _selectedResult;
            if (SetProperty(ref _selectedResult, value))
            {
                previous?.SetSelectedRow(false);
                _selectedResult?.SetSelectedRow(true);
            }
        }
    }

    private bool _resolveDns = true;
    private bool _lookupMac = true;
    private bool _lookupVendor = true;
    private bool _scanIPv4 = true;
    private bool _scanIPv6 = false;
    private int _pingTimeoutMs = 3000;
    private int _portTimeoutMs = 1500;
    private bool _playCompleteSound = true;
    private bool _playStoppedSound = true;

    public bool ResolveDns
    {
        get => _resolveDns;
        set => SetProperty(ref _resolveDns, value);
    }

    public bool LookupMac
    {
        get => _lookupMac;
        set => SetProperty(ref _lookupMac, value);
    }

    public bool LookupVendor
    {
        get => _lookupVendor;
        set => SetProperty(ref _lookupVendor, value);
    }

    public bool ScanIPv4
    {
        get => _scanIPv4;
        set => SetProperty(ref _scanIPv4, value);
    }

    public bool ScanIPv6
    {
        get => _scanIPv6;
        set => SetProperty(ref _scanIPv6, value);
    }

    public int PingTimeoutMs
    {
        get => _pingTimeoutMs;
        set => SetProperty(ref _pingTimeoutMs, value);
    }

    public int PortTimeoutMs
    {
        get => _portTimeoutMs;
        set => SetProperty(ref _portTimeoutMs, value);
    }

    public bool PlayCompleteSound
    {
        get => _playCompleteSound;
        set => SetProperty(ref _playCompleteSound, value);
    }

    public bool PlayStoppedSound
    {
        get => _playStoppedSound;
        set => SetProperty(ref _playStoppedSound, value);
    }

    private bool _showOffline = true;
    private bool _showCached = true;

    public bool ShowOffline
    {
        get => _showOffline;
        set => SetProperty(ref _showOffline, value);
    }

    public bool ShowCached
    {
        get => _showCached;
        set => SetProperty(ref _showCached, value);
    }

    private bool _periodicScanEnabled;
    private int _periodicScanIntervalMinutes = 5;
    private CancellationTokenSource? _periodicCts;

    public bool PeriodicScanEnabled
    {
        get => _periodicScanEnabled;
        set
        {
            if (SetProperty(ref _periodicScanEnabled, value))
            {
                OnPeriodicScanEnabledChanged();
            }
        }
    }

    public int PeriodicScanIntervalMinutes
    {
        get => _periodicScanIntervalMinutes;
        set => SetProperty(ref _periodicScanIntervalMinutes, value);
    }

    public int CurrentSearchIndex { get; private set; } = -1;
    public int SearchNavigationVersion { get; private set; }
    public int SearchHighlightVersion { get; private set; }

    public string SearchStatusText
    {
        get
        {
            if (string.IsNullOrWhiteSpace(SearchText)) return string.Empty;
            if (_searchMatches.Count == 0) return "No matches";
            if (CurrentSearchIndex < 0) return $"{_searchMatches.Count} matches";
            return $"{CurrentSearchIndex + 1} / {_searchMatches.Count}";
        }
    }

    public int SearchMatchCount => _searchMatches.Count;
    public bool CanNavigateSearch => _searchMatches.Count > 0;

    private void PopulateNetworkRanges()
    {
        var ranges = new List<string>();
        try
        {
            var nics = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
            foreach (var nic in nics)
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;

                var ipProps = nic.GetIPProperties();
                foreach (var uni in ipProps.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        var ip = uni.Address;
                        var mask = uni.IPv4Mask;
                        if (mask == null) continue;

                        var ipBytes = ip.GetAddressBytes();
                        var maskBytes = mask.GetAddressBytes();
                        if (ipBytes.Length != 4 || maskBytes.Length != 4) continue;

                        if (ipBytes[0] == 169 && ipBytes[1] == 254) continue;
                        if (ipBytes[0] == 127) continue;

                        var subnetBytes = new byte[4];
                        for (int i = 0; i < 4; i++)
                        {
                            subnetBytes[i] = (byte)(ipBytes[i] & maskBytes[i]);
                        }

                        int cidr = 0;
                        foreach (var b in maskBytes)
                        {
                            int temp = b;
                            while (temp > 0)
                            {
                                if ((temp & 1) == 1) cidr++;
                                temp >>= 1;
                            }
                        }

                        var subnetIp = new IPAddress(subnetBytes);
                        ranges.Add($"{subnetIp}/{cidr}");
                    }
                    else if (uni.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                    {
                        var ip = uni.Address;
                        if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) continue;

                        var ipv6Bytes = ip.GetAddressBytes();
                        if (ipv6Bytes.Length == 16)
                        {
                            var prefixBytes = new byte[16];
                            Array.Copy(ipv6Bytes, prefixBytes, 8);
                            var prefixIp = new IPAddress(prefixBytes);
                            ranges.Add($"{prefixIp}/64");
                        }
                    }
                }
            }
        }
        catch
        {
            // fallback
        }

        ranges.Add("fe80::/112");

        var sortedRanges = ranges
            .Distinct()
            .OrderBy(r => r.Contains(':'))
            .ThenBy(r => r)
            .ToList();

        DetectedRanges.Clear();
        foreach (var r in sortedRanges)
        {
            DetectedRanges.Add(r);
        }

        var firstIpv4 = sortedRanges.FirstOrDefault(r => !r.Contains(':'));
        if (firstIpv4 != null)
        {
            IPRanges = firstIpv4;
        }
        else if (sortedRanges.Count > 0)
        {
            IPRanges = sortedRanges[0];
        }
    }

    private async Task StartStopScanAsync()
    {
        if (ScanState == ScanLifecycleState.Cancelling)
        {
            return;
        }

        if (ScanState == ScanLifecycleState.Scanning || IsScanning || _periodicCts != null)
        {
            TransitionLifecycle(ScanLifecycleState.Cancelling, "Stopping scan...");
            
            bool wasCountingDown = _periodicCts != null;

            _scanCts?.Cancel();
            _periodicCts?.Cancel();
            _periodicCts = null;
            TransitionLifecycle(ScanLifecycleState.Idle, "Ready");

            if (wasCountingDown)
            {
                if (PlayStoppedSound) App.PlayScanStopped();
            }

            return;
        }

        _periodicCts?.Cancel();
        _periodicCts = null;

        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();

        // Does nothing unless the manufacturer list is a month old.
        _ = OuiTable.UpdateAsync();

        try
        {
            var token = _scanCts.Token;

            RunOnUi(() =>
            {
                foreach (var r in _allResults)
                {
                    r.IsOnline = false;
                    r.IsCached = true;
                }
                RefreshFilteredResults();
                UpdateStatusWithCounts("Building scan list...");
            });

            TransitionLifecycle(ScanLifecycleState.Scanning, $"Scanning with {_backend.Name} backend...");
            ScanProgress = null;

            var hosts = await _backend.ScanAsync(
                IPRanges,
                Ports,
                new ScanOptions
                {
                    ScanIPv4 = ScanIPv4,
                    ScanIPv6 = ScanIPv6,
                    ResolveDNS = ResolveDns,
                    LookupMAC = LookupMac,
                    LookupVendor = LookupVendor,
                    PingTimeout = PingTimeoutMs,
                    PortTimeout = PortTimeoutMs,
                    UseRouterSnmp = UseRouterSnmp,
                    SnmpCommunity = SnmpCommunity,
                    RouterAddress = RouterAddress,
                    UniFiAddress = UniFiAddress,
                    UniFiApiKey = UniFiKeyStore.Read(),
                    UniFiFingerprint = UniFiFingerprint
                },
                token,
                onHostFound: row => RunOnUi(() => _ = HandleHostFoundAsync(row)),
                onStatus: status => RunOnUi(() =>
                {
                    _lastBackendStatus = status;
                    UpdateStatusWithCounts(status);
                }),
                onProgress: progress => RunOnUi(() => ScanProgress = progress));

            token.ThrowIfCancellationRequested();

            RunOnUi(() =>
            {
                RefreshFilteredResults();
                TransitionLifecycle(ScanLifecycleState.Completed, $"Scan complete - {Results.Count} active host(s)");

                if (PlayCompleteSound) App.PlayScanComplete();
                
                if (PeriodicScanEnabled)
                {
                    _ = StartPeriodicCountdownAsync();
                }
                else
                {
                    UpdateStatusWithCounts($"Scan complete - {Results.Count} active host(s)");
                }
            });

            LogMockAction($"Scan completed via {_backend.Name} backend.");
        }
        catch (OperationCanceledException)
        {
            RunOnUi(() =>
            {
                RefreshFilteredResults();
                TransitionLifecycle(ScanLifecycleState.Cancelled, "Scan cancelled.");
                UpdateStatusWithCounts("Scan cancelled");
                if (PlayStoppedSound) App.PlayScanStopped();
            });
        }
        catch (Exception ex)
        {
            RunOnUi(() =>
            {
                TransitionLifecycle(ScanLifecycleState.Faulted, $"Scan failed: {ex.Message}");
                UpdateStatusWithCounts($"Error: {ex.Message}");
                if (PlayStoppedSound) App.PlayScanStopped();
            });
        }
        finally
        {
            _scanCts?.Dispose();
            _scanCts = null;
            if (ScanState == ScanLifecycleState.Scanning || ScanState == ScanLifecycleState.Cancelling)
            {
                RunOnUi(() => TransitionLifecycle(ScanLifecycleState.Idle, StatusText));
            }
            else
            {
                IsScanning = false;
                ScanButtonText = PeriodicScanEnabled && _periodicCts != null ? "Stop" : "Scan";
            }
        }
    }

    private async Task HandleHostFoundAsync(ScanResultRow incoming)
    {
        var now = DateTimeOffset.Now;
        incoming.IsOnline = true;
        incoming.IsCached = false;
        incoming.LastSeen = now;

        var normalizedMac = DeviceIdentityHelper.NormalizeMac(incoming.MACAddress);
        // Every row is marked offline when a scan starts, so online means seen in this scan.
        var existingByMac = DeviceIdentityHelper.FindRowForMac(
            _allResults, normalizedMac, incoming.IPAddress, r => r.MACAddress, r => r.IPAddress, r => r.IsOnline);
        var existingByIp = !string.IsNullOrWhiteSpace(incoming.IPAddress)
            ? _allResults.FirstOrDefault(r => string.Equals(r.IPAddress, incoming.IPAddress, StringComparison.OrdinalIgnoreCase))
            : null;

        ScanResultRow persistTarget;

        if (existingByMac is not null)
        {
            var oldIp = existingByMac.IPAddress;
            ScanResultRowIdentity.MergeScanFields(existingByMac, incoming);
            existingByMac.FirstSeen ??= incoming.FirstSeen ?? now;

            if (!string.Equals(oldIp, incoming.IPAddress, StringComparison.OrdinalIgnoreCase))
            {
                UpdateIpIndex(oldIp, incoming.IPAddress);
                existingByMac.IPAddress = incoming.IPAddress;
            }

            if (normalizedMac is not null)
                _resultMacIndex.Add(normalizedMac);

            persistTarget = existingByMac;
        }
        else if (existingByIp is not null && normalizedMac is not null &&
                 DeviceIdentityHelper.NormalizeMac(existingByIp.MACAddress) is string existingMac &&
                 !string.Equals(existingMac, normalizedMac, StringComparison.OrdinalIgnoreCase))
        {
            // IP reused by a different device — retire the old occupant at this IP.
            existingByIp.IsOnline = false;
            existingByIp.IsCached = true;
            existingByIp.RetireLivePortsToCached();

            incoming.FirstSeen ??= now;
            incoming.SetSortedColumn(_sortColumn);
            await HydrateUserMetadataFromDbAsync(incoming, normalizedMac);
            _allResults.Add(incoming);
            RegisterRowIndexes(incoming);
            persistTarget = incoming;
        }
        else if (existingByIp is not null)
        {
            ScanResultRowIdentity.MergeScanFields(existingByIp, incoming);
            existingByIp.FirstSeen ??= incoming.FirstSeen ?? now;

            if (normalizedMac is not null && DeviceIdentityHelper.NormalizeMac(existingByIp.MACAddress) is null)
            {
                existingByIp.MACAddress = incoming.MACAddress;
                _resultMacIndex.Add(normalizedMac);
                await HydrateUserMetadataFromDbAsync(existingByIp, normalizedMac);
            }

            persistTarget = existingByIp;
        }
        else
        {
            incoming.FirstSeen ??= now;
            incoming.SetSortedColumn(_sortColumn);
            if (normalizedMac is not null)
                await HydrateUserMetadataFromDbAsync(incoming, normalizedMac);
            _allResults.Add(incoming);
            RegisterRowIndexes(incoming);
            persistTarget = incoming;
        }

        ScheduleResultsRefresh();
        await PersistDeviceAsync(persistTarget);
    }

    /// <summary>
    /// Short port scans report most hosts within moments of each other. Redrawing the list once
    /// for each of them stalls the window, so reports close together share one redraw.
    /// </summary>
    private void ScheduleResultsRefresh()
    {
        if (_dispatcherQueue is null)
        {
            RefreshFilteredResults();
            return;
        }

        if (_resultsRefreshTimer is null)
        {
            _resultsRefreshTimer = _dispatcherQueue.CreateTimer();
            _resultsRefreshTimer.Interval = TimeSpan.FromMilliseconds(250);
            _resultsRefreshTimer.IsRepeating = false;
            _resultsRefreshTimer.Tick += (_, _) => RefreshFilteredResults();
        }

        // Not restarted while waiting, so a steady stream of hosts still shows up.
        if (!_resultsRefreshTimer.IsRunning) _resultsRefreshTimer.Start();
    }

    private void RegisterRowIndexes(ScanResultRow row)
    {
        if (!string.IsNullOrWhiteSpace(row.IPAddress))
            _resultIPIndex.Add(row.IPAddress);
        var mac = DeviceIdentityHelper.NormalizeMac(row.MACAddress);
        if (mac is not null)
            _resultMacIndex.Add(mac);
    }

    private void UpdateIpIndex(string? oldIp, string newIp)
    {
        if (!string.IsNullOrWhiteSpace(oldIp) &&
            !_allResults.Any(r => !string.Equals(r.IPAddress, newIp, StringComparison.OrdinalIgnoreCase) &&
                                   string.Equals(r.IPAddress, oldIp, StringComparison.OrdinalIgnoreCase)))
        {
            _resultIPIndex.Remove(oldIp);
        }

        if (!string.IsNullOrWhiteSpace(newIp))
            _resultIPIndex.Add(newIp);
    }

    private async Task HydrateUserMetadataFromDbAsync(ScanResultRow row, string normalizedMac)
    {
        try
        {
            var dbDevice = await _dbService.GetDeviceByMacAsync(normalizedMac);
            if (dbDevice is not null)
                ScanResultRowIdentity.ApplyUserMetadata(row, dbDevice);
        }
        catch
        {
            // non-fatal
        }
    }

    public async Task UpdateUserMetadataAsync(ScanResultRow row, UserDeviceMetadata patch)
    {
        var mac = DeviceIdentityHelper.NormalizeMac(row.MACAddress);
        if (mac is null) return;

        if (patch.UpdateCustomName) row.CustomName = patch.CustomName ?? string.Empty;
        if (patch.UpdateOperatingSystem) row.OperatingSystem = patch.OperatingSystem ?? string.Empty;
        if (patch.UpdateOsHint) row.OsHint = patch.OsHint ?? string.Empty;
        if (patch.UpdateOsHintSource) row.OsHintSource = patch.OsHintSource ?? string.Empty;
        if (patch.UpdateDeviceIconKey) row.DeviceIconKey = string.IsNullOrWhiteSpace(patch.DeviceIconKey) ? "Generic" : patch.DeviceIconKey;
        if (patch.UpdateTags) row.SetTags(DeviceIdentityHelper.ParseTags(patch.TagsJson));
        if (patch.UpdateNotes) row.Notes = patch.Notes ?? string.Empty;
        if (patch.UpdatePortActions) row.SetPortActionsFromJson(patch.PortActionsJson);

        try
        {
            await _dbService.UpdateUserMetadataAsync(mac, patch);
        }
        catch
        {
            // non-fatal
        }
    }

    public void SelectNextDevice()
    {
        if (DeepInfoDevices.Count == 0) return;
        var idx = SelectedResult is null ? -1 : DeepInfoDevices.IndexOf(SelectedResult);
        SelectedResult = DeepInfoDevices[(idx + 1) % DeepInfoDevices.Count];
    }

    public void SelectPreviousDevice()
    {
        if (DeepInfoDevices.Count == 0) return;
        var idx = SelectedResult is null ? 0 : DeepInfoDevices.IndexOf(SelectedResult);
        SelectedResult = DeepInfoDevices[idx <= 0 ? DeepInfoDevices.Count - 1 : idx - 1];
    }

    public IEnumerable<string> GetAllTags()
        => _allResults.SelectMany(r => r.Tags).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(t => t);

    public async Task PersistDevicePublicAsync(ScanResultRow row) => await PersistDeviceAsync(row);

    public DatabaseService Database => _dbService;

    public IScannerBackend Backend => _backend;

    private async Task StartPeriodicCountdownAsync()
    {
        _periodicCts?.Cancel();
        _periodicCts = new CancellationTokenSource();
        var token = _periodicCts.Token;

        try
        {
            RunOnUi(() =>
            {
                ScanButtonText = "Stop";
            });

            int remainingSeconds = _periodicScanIntervalMinutes * 60;
            while (remainingSeconds > 0)
            {
                token.ThrowIfCancellationRequested();

                int minutes = remainingSeconds / 60;
                int seconds = remainingSeconds % 60;

                RunOnUi(() =>
                {
UpdateCounts();
                    StatusText = $"Next scan in {minutes:D2}:{seconds:D2}";
                });

                await Task.Delay(1000, token);
                remainingSeconds--;
            }

            token.ThrowIfCancellationRequested();

            RunOnUi(async () =>
            {
                _periodicCts = null;
                await StartStopScanAsync();
            });
        }
        catch (OperationCanceledException)
        {
            RunOnUi(() =>
            {
                ScanButtonText = "Scan";
            });
        }
    }

    private void OnPeriodicScanEnabledChanged()
    {
        if (!_periodicScanEnabled)
        {
            _periodicCts?.Cancel();
            _periodicCts = null;
            ScanButtonText = "Scan";
            UpdateStatusWithCounts();
        }
    }




    private List<ScanResultRow> BuildMockTargetList()
    {
        var set = new List<ScanResultRow>();
        var now = DateTimeOffset.Now;

        for (var i = 20; i < 32; i++)
        {
            set.Add(new ScanResultRow
            {
                IsOnline = true,
                IsCached = false,
                CustomName = i % 2 == 0 ? $"Desk-{i}" : string.Empty,
                FirstSeen = now.AddMinutes(-_random.Next(3, 240)),
                LastSeen = now,
                IPAddress = $"192.168.1.{i}",
                Hostname = $"host-{i}",
                MACAddress = $"A4-5E-60-1F-2A-{i:X2}",
                Vendor = i % 3 == 0 ? "Ubiquiti Inc" : "Intel Corporate",
                OpenPorts = i % 2 == 0 ? "22, 80, 443" : "80",
                IPv6Address = i % 4 == 0 ? $"fd00::a45e:60ff:fe1f:{i:X2}" : string.Empty
            });
        }

        return set;
    }

    private void ClearResults()
    {
        _allResults.Clear();
        Results.Clear();
        _resultIPIndex.Clear();
        _resultMacIndex.Clear();
        CurrentSearchIndex = -1;
        ApplySortColumnHighlights();
        ApplySearchHighlights();
        RefreshStatus();
        StatusText = "Ready";
    }

    private async Task ExportCsvAsync()
    {
        if (Results.Count == 0)
        {
            LogMockAction("No results to export.");
            return;
        }

        var csv = new StringBuilder();
        csv.AppendLine("IP Address,Hostname,MAC Address,Vendor,Open Ports,IPv6 Address,Custom Name,First Seen,Last Seen,Status");
        foreach (var row in Results)
        {
            csv.AppendLine($"\"{row.IPAddress}\",\"{row.Hostname}\",\"{row.MACAddress}\",\"{row.Vendor}\",\"{row.OpenPorts}\",\"{row.IPv6Address}\",\"{row.CustomName}\",\"{row.FirstSeen}\",\"{row.LastSeen}\",\"{row.StateLabel}\"");
        }

        var defaultName = $"NetworkScan_{DateTime.Now:yyyyMMdd_HHmmss}.csv";
        var args = new SaveFileEventArgs(defaultName, ".csv", csv.ToString());
        
        if (SaveFileRequested != null)
        {
            await SaveFileRequested.Invoke(this, args);
        }

        if (args.ResultFilePath != null)
        {
            LogMockAction($"Exported {Results.Count} row(s) to CSV: {args.ResultFilePath}");
        }
        else
        {
            LogMockAction("CSV export cancelled.");
        }
    }

    private void ExecuteBrowsePort(object? parameter)
    {
        if (parameter is not string paramStr) return;

        string? url = null;
        if (paramStr.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || 
            paramStr.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            url = paramStr;
        }
        else if (SelectedResult != null)
        {
            var match = System.Text.RegularExpressions.Regex.Match(paramStr, @"(\d+)");
            if (match.Success && int.TryParse(match.Value, out var port))
            {
                var scheme = paramStr.Contains("https", StringComparison.OrdinalIgnoreCase) || port is 443 or 8443 or 9443 ? "https" : "http";
                url = $"{scheme}://{SelectedResult.IPAddress}:{port}";
            }
        }

        if (!string.IsNullOrEmpty(url))
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
                LogMockAction($"Browsed to {url}");
            }
            catch (Exception ex)
            {
                LogMockAction($"Error browsing to {url}: {ex.Message}");
            }
        }
    }

    private void ExecuteShell(object? parameter)
    {
        if (SelectedResult == null) return;

        var paramStr = parameter as string ?? "";
        var ip = SelectedResult.IPAddress;

        if (paramStr.Contains("RDP", StringComparison.OrdinalIgnoreCase) || paramStr.Contains("3389"))
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mstsc", $"/v:{ip}") { UseShellExecute = true });
                LogMockAction($"Launched RDP to {ip}");
            }
            catch (Exception ex)
            {
                LogMockAction($"Error launching RDP: {ex.Message}");
            }
        }
        else
        {
            string? protocol = null;
            int port = 0;

            if (paramStr.Contains("SSH", StringComparison.OrdinalIgnoreCase) || paramStr.Contains("22"))
            {
                protocol = "ssh";
                port = 22;
            }
            else
            {
                var match = System.Text.RegularExpressions.Regex.Match(paramStr, @"(\d+)");
                if (match.Success)
                {
                    int.TryParse(match.Value, out port);
                }
            }

            try
            {
                string cmd = protocol switch
                {
                    "ssh" => $"ssh {ip}",
                    _     => port > 0 ? $"# {ip}:{port}" : $"# {ip}",
                };

                if (TryLaunch("wt.exe", $"new-tab -- powershell -NoExit -Command \"{cmd}\""))
                {
                    LogMockAction($"Launched WT session: {cmd}");
                    return;
                }
                if (TryLaunch("powershell.exe", $"-NoExit -Command \"{cmd}\""))
                {
                    LogMockAction($"Launched PowerShell session: {cmd}");
                    return;
                }
                if (TryLaunch("cmd.exe", $"/k echo {cmd}"))
                {
                    LogMockAction($"Launched CMD session: {cmd}");
                    return;
                }
            }
            catch (Exception ex)
            {
                LogMockAction($"Error launching shell: {ex.Message}");
            }
        }
    }

    private static bool TryLaunch(string exe, string args)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe, args) { UseShellExecute = true });
            return true;
        }
        catch { return false; }
    }

    private void ExecuteCopyField(object? parameter)
    {
        if (SelectedResult == null || parameter is not string fieldName) return;

        string? val = fieldName.ToLowerInvariant() switch
        {
            "ip" or "ip address" => SelectedResult.IPAddress,
            "hostname" => SelectedResult.Hostname,
            "mac" or "mac address" => SelectedResult.MACAddress,
            "vendor" => SelectedResult.Vendor,
            "open ports" => SelectedResult.OpenPorts,
            "ipv6" or "ipv6 address" => SelectedResult.IPv6Address,
            "custom name" => SelectedResult.CustomName,
            _ => null
        };

        if (!string.IsNullOrEmpty(val))
        {
            try
            {
                var package = new Windows.ApplicationModel.DataTransfer.DataPackage();
                package.SetText(val);
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(package);
                Windows.ApplicationModel.DataTransfer.Clipboard.Flush();
                LogMockAction($"Copied {fieldName}: {val}");
            }
            catch (Exception ex)
            {
                LogMockAction($"Failed to copy to clipboard: {ex.Message}");
            }
        }
    }


    private void TransitionLifecycle(ScanLifecycleState nextState, string? statusText = null)
    {
        ScanState = nextState;

        switch (nextState)
        {
            case ScanLifecycleState.Scanning:
                IsScanning = true;
                ScanButtonText = "Stop";
                break;
            case ScanLifecycleState.Cancelling:
                IsScanning = true;
                ScanButtonText = "Stopping...";
                break;
            default:
                IsScanning = false;
                ScanButtonText = PeriodicScanEnabled && _periodicCts != null ? "Stop" : "Scan";
                break;
        }

        if (!string.IsNullOrWhiteSpace(statusText))
        {
            StatusText = statusText;
        }

        System.Diagnostics.Debug.WriteLine($"[{DateTime.Now:HH:mm:ss}] ScanState -> {nextState} | {StatusText}");
    }

    private void RunOnUi(Action action)
    {
        if (_dispatcherQueue is null || _dispatcherQueue.HasThreadAccess)
        {
            action();
            return;
        }

        _dispatcherQueue.TryEnqueue(() => action());
    }

    private void UpdateStatusWithCounts(string? phase = null)
    {
        if (!string.IsNullOrWhiteSpace(phase))
        {
            _lastBackendStatus = phase;
        }

        UpdateCounts();
        StatusText = string.IsNullOrWhiteSpace(_lastBackendStatus) ? "Ready" : _lastBackendStatus;
    }

    private void UpdateCounts()
    {
        LiveCount = _allResults.Count(r => !r.IsCached);
        CachedCount = _allResults.Count(r => r.IsCached);
        TotalCount = _allResults.Count;
    }

    private static long IPv4SortKey(string ip)
    {
        if (IPAddress.TryParse(ip, out var p) && p.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = p.GetAddressBytes();
            return ((long)b[0] << 24) | ((long)b[1] << 16) | ((long)b[2] << 8) | b[3];
        }

        return long.MaxValue;
    }

    private void ToggleSearchState()
    {
        _searchHighlightTimer?.Stop();

        if (IsSearching)
        {
            IsSearching = false;
            ShowFindPanel = false;
            SearchText = string.Empty;
            CurrentSearchIndex = -1;
            return;
        }

        IsSearching = true;
        ShowFindPanel = true;
        CurrentSearchIndex = -1;
        ApplySearchHighlights();
    }

    private void FindNext()
    {
        if (_searchMatches.Count == 0)
        {
            CurrentSearchIndex = -1;
            SelectedResult = null;
            ApplySearchHighlights();
            return;
        }

        CurrentSearchIndex = (CurrentSearchIndex + 1) % _searchMatches.Count;
        SelectedResult = _searchMatches[CurrentSearchIndex];
        UpdateSearchNavigationHighlight();
        SearchNavigationVersion++;
        RaisePropertyChanged(nameof(SearchNavigationVersion));
        LogMockAction($"Find next: {_searchMatches[CurrentSearchIndex].IPAddress}");
    }

    private void FindPrevious()
    {
        if (_searchMatches.Count == 0)
        {
            CurrentSearchIndex = -1;
            SelectedResult = null;
            ApplySearchHighlights();
            return;
        }

        CurrentSearchIndex = (CurrentSearchIndex - 1 + _searchMatches.Count) % _searchMatches.Count;
        SelectedResult = _searchMatches[CurrentSearchIndex];
        UpdateSearchNavigationHighlight();
        SearchNavigationVersion++;
        RaisePropertyChanged(nameof(SearchNavigationVersion));
        LogMockAction($"Find previous: {_searchMatches[CurrentSearchIndex].IPAddress}");
    }

    private void ScheduleSearchHighlights()
    {
        if (string.IsNullOrWhiteSpace(SearchText))
        {
            _searchHighlightTimer?.Stop();
            ApplySearchHighlights();
            return;
        }

        if (_searchHighlightTimer is null)
        {
            ApplySearchHighlights();
            return;
        }

        _searchHighlightTimer.Stop();
        _searchHighlightTimer.Start();
    }

    private void ApplySearchHighlights()
    {
        var term = SearchText.Trim();
        _searchMatches.Clear();

        if (string.IsNullOrEmpty(term))
        {
            foreach (var row in Results)
            {
                ClearRowSearchState(row);
            }

            NotifySearchStatusChanged();
            RefreshDeepInfoDeviceList();
            return;
        }

        foreach (var row in Results)
        {
            if (RowMatchesTerm(row, term))
            {
                _searchMatches.Add(row);
            }
        }

        var matchSet = new HashSet<ScanResultRow>(_searchMatches);
        foreach (var row in Results)
        {
            if (matchSet.Contains(row))
            {
                row.IsSearchMatch = true;
                row.SearchQuery = term;
            }
            else
            {
                row.IsSearchMatch = false;
                row.SearchQuery = string.Empty;
            }

            row.IsCurrentSearchHit = CurrentSearchIndex >= 0
                && CurrentSearchIndex < _searchMatches.Count
                && ReferenceEquals(_searchMatches[CurrentSearchIndex], row);
        }

        NotifySearchStatusChanged();
        RefreshDeepInfoDeviceList();
    }

    private void RefreshDeepInfoDeviceList()
    {
        DeepInfoDevices.Clear();
        var term = SearchText.Trim();
        foreach (var row in Results)
        {
            if (string.IsNullOrEmpty(term) || RowMatchesTerm(row, term))
                DeepInfoDevices.Add(row);
        }

        DeepInfoListVersion++;
        RaisePropertyChanged(nameof(DeepInfoListVersion));
    }

    private static bool PassesScopeFilter(ScanResultRow row, string ipRanges, bool showCached, bool showOffline)
    {
        if (!NetworkScanner.Core.NetworkScannerUtils.IsIpInRanges(row.IPAddress, ipRanges)) return false;
        if (row.IsCached) return showCached;
        if (!row.IsOnline) return showOffline;
        return true;
    }

    private bool RowPassesScopeFilter(ScanResultRow row) =>
        PassesScopeFilter(row, IPRanges, ShowCached, ShowOffline);

    private void UpdateSearchNavigationHighlight()
    {
        for (var i = 0; i < _searchMatches.Count; i++)
        {
            _searchMatches[i].IsCurrentSearchHit = i == CurrentSearchIndex;
        }

        NotifySearchStatusChanged();
    }

    private static void ClearRowSearchState(ScanResultRow row)
    {
        row.IsSearchMatch = false;
        row.IsCurrentSearchHit = false;
        row.SearchQuery = string.Empty;
    }

    private static bool RowMatchesTerm(ScanResultRow row, string term)
    {
        var comparison = StringComparison.OrdinalIgnoreCase;
        return row.IPAddress.Contains(term, comparison) ||
               row.Hostname.Contains(term, comparison) ||
               row.MACAddress.Contains(term, comparison) ||
               row.Vendor.Contains(term, comparison) ||
               row.OpenPorts.Contains(term, comparison) ||
               row.IPv6Address.Contains(term, comparison) ||
               row.CustomName.Contains(term, comparison) ||
               row.DisplayName.Contains(term, comparison) ||
               row.TagsDisplay.Contains(term, comparison) ||
               row.Notes.Contains(term, comparison) ||
               row.DeviceIconKey.Contains(term, comparison);
    }

    private void NotifySearchStatusChanged()
    {
        SearchHighlightVersion++;
        RaisePropertyChanged(nameof(SearchHighlightVersion));
        RaisePropertyChanged(nameof(SearchStatusText));
        RaisePropertyChanged(nameof(SearchMatchCount));
        RaisePropertyChanged(nameof(CanNavigateSearch));
    }

    private void ApplySortColumnHighlights()
    {
        foreach (var row in Results)
        {
            row.SetSortedColumn(_sortColumn);
        }
    }

    private void LoadMockCachedDevices()
    {
        var now = DateTimeOffset.Now;

        _allResults.Add(new ScanResultRow
        {
            IsOnline = true,
            IsCached = true,
            CustomName = "NAS",
            FirstSeen = now.AddDays(-20),
            LastSeen = now.AddHours(-8),
            IPAddress = "192.168.1.10",
            Hostname = "nas-main",
            MACAddress = "B8-27-EB-55-12-99",
            Vendor = "Raspberry Pi Foundation",
            OpenPorts = "22, 445",
            IPv6Address = "fd00::b827:ebff:fe55:1299"
        });

        _allResults.Add(new ScanResultRow
        {
            IsOnline = false,
            IsCached = true,
            CustomName = "Printer",
            FirstSeen = now.AddDays(-11),
            LastSeen = now.AddHours(-28),
            IPAddress = "192.168.1.40",
            Hostname = "hp-laserjet",
            MACAddress = "D0-37-45-A1-18-CC",
            Vendor = "HP Inc.",
            OpenPorts = "80, 9100",
            IPv6Address = string.Empty
        });

        RefreshFilteredResults();
    }

    private async Task LoadCachedDevicesAsync()
    {
        try
        {
            var devices = await _dbService.GetAllDevicesAsync();

            RunOnUi(() =>
            {
                foreach (var d in devices)
                {
                    var mac = DeviceIdentityHelper.NormalizeMac(d.MACAddress);
                    if (mac is null) continue;

                    var existing = DeviceIdentityHelper.FindExistingRow(_allResults, mac, d.IPAddress ?? string.Empty, r => r.MACAddress, r => r.IPAddress);
                    if (existing is not null)
                    {
                        existing.IPAddress = d.IPAddress ?? existing.IPAddress;
                        existing.IsCached = true;
                        existing.IsOnline = false;
                        ScanResultRowIdentity.ApplyUserMetadata(existing, d);
                        if (!string.IsNullOrWhiteSpace(existing.IPAddress))
                            _resultIPIndex.Add(existing.IPAddress);
                        _resultMacIndex.Add(mac);
                        continue;
                    }

                    if (string.IsNullOrWhiteSpace(d.IPAddress))
                        continue;

                    var row = new ScanResultRow
                    {
                        IsOnline = false,
                        IsCached = true,
                        FirstSeen = d.FirstSeen.HasValue ? new DateTimeOffset(d.FirstSeen.Value) : null,
                        LastSeen = d.LastSeen.HasValue ? new DateTimeOffset(d.LastSeen.Value) : null,
                        IPAddress = d.IPAddress ?? string.Empty,
                        Hostname = d.Hostname ?? string.Empty,
                        MACAddress = d.MACAddress ?? string.Empty,
                        Vendor = d.Vendor ?? string.Empty,
                        OpenPorts = d.OpenPortsString ?? string.Empty,
                        IPv6Address = d.IPv6Address ?? string.Empty
                    };
                    ScanResultRowIdentity.ApplyUserMetadata(row, d);
                    _allResults.Add(row);
                    RegisterRowIndexes(row);
                    _resultMacIndex.Add(mac);
                }

                RefreshFilteredResults();
                UpdateStatusWithCounts("Ready");
            });
        }
        catch
        {
            // non-fatal cache load
        }
    }

    private async Task PersistDeviceAsync(ScanResultRow row)
    {
        try
        {
            // Copied here, on the row's own thread. SQLite's "async" calls block their caller,
            // so the write itself goes to a background thread, one at a time.
            var device = ScanResultRowIdentity.ToScanResult(row);
            await _persistGate.WaitAsync();
            try
            {
                await Task.Run(() => _dbService.UpsertDeviceAsync(device));
            }
            finally
            {
                _persistGate.Release();
            }
        }
        catch
        {
            // non-fatal persistence failure
        }
    }

    private static List<int> ParseOpenPorts(string portsText)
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

    private void SetScanUiState(bool isScanning, string? statusText = null)
    {
        IsScanning = isScanning;
        ScanButtonText = isScanning ? "Stop" : "Scan";

        if (!string.IsNullOrWhiteSpace(statusText))
        {
            StatusText = statusText;
        }
    }

    private void LogScanTransition(string message)
    {
        if (_scanStateTransitions.Count >= 100)
        {
            _scanStateTransitions.RemoveAt(_scanStateTransitions.Count - 1);
        }

        _scanStateTransitions.Insert(0, message);
        MockActionLog = string.Join(Environment.NewLine, _scanStateTransitions.Take(10));
    }
    private void RefreshStatus()
    {
        UpdateCounts();
        StatusText = "Ready";
    }

    private void LogMockAction(string message)
    {
        MockActionLog = $"{DateTime.Now:HH:mm:ss}  {message}";
    }

    public bool IsColumnVisible(string key)
        => ColumnSettings.FirstOrDefault(c => c.Key == key)?.IsVisible ?? true;

    public string CurrentSortColumn => _sortColumn;
    public bool IsSortAscending => _sortAscending;

    public void SortBy(string columnKey)
    {
        if (string.IsNullOrWhiteSpace(columnKey)) return;

        if (string.Equals(_sortColumn, columnKey, StringComparison.OrdinalIgnoreCase))
        {
            _sortAscending = !_sortAscending;
        }
        else
        {
            _sortColumn = columnKey;
            _sortAscending = true;
        }

        RaisePropertyChanged(nameof(CurrentSortColumn));
        RaisePropertyChanged(nameof(IsSortAscending));

        RefreshFilteredResults();
    }

    private void RefreshFilteredResults()
    {
        var filtered = _allResults.Where(RowPassesScopeFilter);

        // Apply active sorting dynamically
        IEnumerable<ScanResultRow> ordered = _sortColumn switch
        {
            "Hostname" => _sortAscending ? filtered.OrderBy(r => r.Hostname) : filtered.OrderByDescending(r => r.Hostname),
            "IPAddress" => _sortAscending ? filtered.OrderBy(r => IPv4SortKey(r.IPAddress)).ThenBy(r => r.IPAddress, StringComparer.OrdinalIgnoreCase) : filtered.OrderByDescending(r => IPv4SortKey(r.IPAddress)).ThenByDescending(r => r.IPAddress, StringComparer.OrdinalIgnoreCase),
            "MACAddress" => _sortAscending ? filtered.OrderBy(r => r.MACAddress) : filtered.OrderByDescending(r => r.MACAddress),
            "StateLabel" => _sortAscending ? filtered.OrderBy(r => r.StateLabel) : filtered.OrderByDescending(r => r.StateLabel),
            "Vendor" => _sortAscending ? filtered.OrderBy(r => r.Vendor) : filtered.OrderByDescending(r => r.Vendor),
            "FirstSeen" => _sortAscending ? filtered.OrderBy(r => r.FirstSeen) : filtered.OrderByDescending(r => r.FirstSeen),
            "LastSeen" => _sortAscending ? filtered.OrderBy(r => r.LastSeen) : filtered.OrderByDescending(r => r.LastSeen),
            "OpenPorts" => _sortAscending ? filtered.OrderBy(r => r.OpenPorts) : filtered.OrderByDescending(r => r.OpenPorts),
            "CustomName" => _sortAscending ? filtered.OrderBy(r => r.CustomName) : filtered.OrderByDescending(r => r.CustomName),
            "IPv6Address" => _sortAscending ? filtered.OrderBy(r => r.IPv6Address) : filtered.OrderByDescending(r => r.IPv6Address),
            _ => _sortAscending ? filtered.OrderBy(r => r.IPAddress) : filtered.OrderByDescending(r => r.IPAddress)
        };

        var selected = SelectedResult;

        // Only touch rows that moved: a full refill on every scan result redraws the whole list.
        CollectionSync.Apply(Results, ordered.ToList());

        if (selected != null && Results.Contains(selected))
        {
            SelectedResult = selected;
        }
        else
        {
            SelectedResult = null;
        }

        ApplySortColumnHighlights();
        ApplySearchHighlights();
        UpdateStatusWithCounts();
        RowsRefreshed?.Invoke();
    }

    /// <summary>Raised after Results is updated; rows that stayed in place may hold new values.</summary>
    public event Action? RowsRefreshed;

    private void SaveSettings()
    {
        try
        {
            var settings = new ScannerScopeSettings
            {
                IPRanges = IPRanges,
                Ports = Ports,
                DeepScanPorts = DeepScanPorts,
                ScanIPv6 = ScanIPv6,
                ResolveDns = ResolveDns,
                LookupMac = LookupMac,
                LookupVendor = LookupVendor,
                ScanIPv4 = ScanIPv4,
                PingTimeoutMs = PingTimeoutMs,
                PortTimeoutMs = PortTimeoutMs,
                PlayCompleteSound = PlayCompleteSound,
                PlayStoppedSound = PlayStoppedSound,
                ShowOffline = ShowOffline,
                ShowCached = ShowCached,
                PeriodicScanEnabled = PeriodicScanEnabled,
                PeriodicScanIntervalMinutes = PeriodicScanIntervalMinutes,
                UniFiAddress = UniFiAddress,
                UniFiFingerprint = UniFiFingerprint,
                UseRouterSnmp = UseRouterSnmp,
                SnmpCommunity = SnmpCommunity,
                RouterAddress = RouterAddress
            };

            var dir = Path.GetDirectoryName(_settingsPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = System.Text.Json.JsonSerializer.Serialize(settings);
            File.WriteAllText(_settingsPath, json);
        }
        catch
        {
            // ignore
        }
    }

    private void LoadSettings()
    {
        try
        {
            if (File.Exists(_settingsPath))
            {
                var json = File.ReadAllText(_settingsPath);
                var settings = System.Text.Json.JsonSerializer.Deserialize<ScannerScopeSettings>(json);
                if (settings != null)
                {
                    IPRanges = settings.IPRanges;
                    Ports = settings.Ports;
                    if (!string.IsNullOrWhiteSpace(settings.DeepScanPorts))
                        DeepScanPorts = settings.DeepScanPorts;
                    ScanIPv6 = settings.ScanIPv6;
                    ResolveDns = settings.ResolveDns;
                    LookupMac = settings.LookupMac;
                    LookupVendor = settings.LookupVendor;
                    ScanIPv4 = settings.ScanIPv4;
                    PingTimeoutMs = settings.PingTimeoutMs;
                    PortTimeoutMs = settings.PortTimeoutMs;
                    PlayCompleteSound = settings.PlayCompleteSound;
                    PlayStoppedSound = settings.PlayStoppedSound;
                    ShowOffline = settings.ShowOffline;
                    ShowCached = settings.ShowCached;
                    PeriodicScanEnabled = settings.PeriodicScanEnabled;
                    PeriodicScanIntervalMinutes = settings.PeriodicScanIntervalMinutes;
                    UniFiAddress = settings.UniFiAddress;
                    UniFiFingerprint = settings.UniFiFingerprint;
                    UseRouterSnmp = settings.UseRouterSnmp;
                    SnmpCommunity = settings.SnmpCommunity;
                    RouterAddress = settings.RouterAddress;
                }
            }
        }
        catch
        {
            // ignore
        }
    }
}

public class ScannerScopeSettings
{
    public string IPRanges { get; set; } = string.Empty;
    public string Ports { get; set; } = "80";
    public string DeepScanPorts { get; set; } = "22,80,443,8080-8090";
    public bool ScanIPv6 { get; set; }
    public bool ResolveDns { get; set; } = true;
    public bool LookupMac { get; set; } = true;
    public bool LookupVendor { get; set; } = true;
    public bool ScanIPv4 { get; set; } = true;
    public int PingTimeoutMs { get; set; } = 3000;
    public int PortTimeoutMs { get; set; } = 1500;
    public bool PlayCompleteSound { get; set; } = true;
    public bool PlayStoppedSound { get; set; } = true;
    public bool ShowOffline { get; set; }
    public bool ShowCached { get; set; } = true;
    public bool PeriodicScanEnabled { get; set; }
    public int PeriodicScanIntervalMinutes { get; set; } = 5;
    public string UniFiAddress { get; set; } = string.Empty;
    public string UniFiFingerprint { get; set; } = string.Empty;
    public bool UseRouterSnmp { get; set; } = true;
    public string SnmpCommunity { get; set; } = "public";
    public string RouterAddress { get; set; } = string.Empty;
}

public class SaveFileEventArgs : EventArgs
{
    public string DefaultFileName { get; }
    public string FileExtension { get; }
    public string Content { get; }
    public string? ResultFilePath { get; set; }

    public SaveFileEventArgs(string defaultFileName, string fileExtension, string content)
    {
        DefaultFileName = defaultFileName;
        FileExtension = fileExtension;
        Content = content;
    }
}




