namespace NetworkScanner;

using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.ComponentModel;
using System.Collections.ObjectModel;
using NetworkScanner.Models;
using NetworkScanner.Services;
using NetworkScanner.Core;
using Microsoft.Win32;

public partial class MainWindow : Window
{
    private readonly NetworkScannerService _scannerService;
    private readonly DatabaseService _dbService;
    private readonly ObservableCollection<ScanResult> _results;
    private readonly ICollectionView _resultsView;
    private readonly HashSet<string> _resultIPIndex = new();
    private readonly HashSet<string> _resultMacIndex = new(StringComparer.OrdinalIgnoreCase);

    // Search state
    private List<ScanResult> _searchMatches = new();
    private int _searchIndex = -1;
    private string _searchTerm = "";
    private readonly string _columnLayoutPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetworkScanner", "column-layout.json");

    // Periodic scan state
    private CancellationTokenSource? _periodicCts;

    public MainWindow()
    {
        InitializeComponent();

        if (!IsRunningAsAdmin())
        {
            AdminWarningText.Visibility = Visibility.Visible;
            RestartAdminBtn.Visibility = Visibility.Visible;
        }

        _dbService = new DatabaseService();
        _ = _dbService.InitializeAsync();

        _scannerService = new NetworkScannerService(_dbService);
        _results        = new ObservableCollection<ScanResult>();
        _resultsView    = System.Windows.Data.CollectionViewSource.GetDefaultView(_results);
        _resultsView.Filter = FilterResults;
        ResultsGrid.ItemsSource = _resultsView;

        _scannerService.HostFound     += (_, r) => Dispatcher.Invoke(() => AddResultToGrid(r));
        _scannerService.StatusChanged += (_, s) => Dispatcher.Invoke(() => UpdateStatus(s));
        _scannerService.ScanCompleted += (_, _) => Dispatcher.Invoke(OnScanCompleted);

        Loaded += (_, _) => LoadColumnLayoutOrDefault();
        Closing += (_, _) => SaveColumnLayout();
        Deactivated += (_, _) => { FindPopup.IsOpen = false; OptionsPopup.IsOpen = false; };

        _ = LoadCachedDevicesAsync();

        // Ctrl+F opens the find popup
        InputBindings.Add(new KeyBinding(
            new RelayCommand(_ => OpenFindPopup()),
            new KeyGesture(Key.F, ModifierKeys.Control)));

        // Build context menu dynamically when it opens so it always reflects
        // the currently selected row
        ResultsGrid.ContextMenuOpening += ResultsGrid_ContextMenuOpening;
        ResultsGrid.ContextMenu = new ContextMenu(); // placeholder — rebuilt on open

        // Close the find and options popups when the user clicks anywhere outside them.
        PreviewMouseDown += (_, e) =>
        {
            if (FindPopup.IsOpen)
            {
                if (FindPopup.Child is Visual popupRoot &&
                    e.OriginalSource is DependencyObject src &&
                    popupRoot.IsAncestorOf(src))
                {
                    // inside
                }
                else
                {
                    FindPopup.IsOpen = false;
                }
            }

            if (OptionsPopup.IsOpen)
            {
                if (OptionsPopup.Child is Visual popupRoot2 &&
                    e.OriginalSource is DependencyObject src2 &&
                    popupRoot2.IsAncestorOf(src2))
                {
                    // inside
                }
                else
                {
                    OptionsPopup.IsOpen = false;
                }
            }
        };

        // Pre-fill ports only if blank
        if (string.IsNullOrWhiteSpace(PortsText.Text))
            PortsText.Text = "80";

        // Set version from assembly, fall back to csproj literal
        var ver = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
        VersionText.Text = ver != null ? $"v{ver.Major}.{ver.Minor}.{ver.Build}" : "v1.0.2";

        PopulateNetworkRanges();

        RangesText.SelectionChanged += (s, e) => { _resultsView?.Refresh(); RefreshStatusCounts(); };
        RangesText.LostFocus += (s, e) => { _resultsView?.Refresh(); RefreshStatusCounts(); };
        RangesText.AddHandler(System.Windows.Controls.TextBox.TextChangedEvent, new System.Windows.Controls.TextChangedEventHandler((s, e) => { _resultsView?.Refresh(); RefreshStatusCounts(); }));
    }

    // ── Port parsing ─────────────────────────────────────────────────────────

    private static List<int> ParsePorts(string input)
    {
        var ports = new HashSet<int>();
        if (string.IsNullOrWhiteSpace(input)) return new();

        foreach (var item in input.Split(','))
        {
            var t = item.Trim();
            if (t.Contains('-'))
            {
                var p = t.Split('-');
                if (p.Length == 2 &&
                    int.TryParse(p[0].Trim(), out int s) &&
                    int.TryParse(p[1].Trim(), out int e))
                    for (int i = s; i <= e; i++)
                        if (i is >= 1 and <= 65535) ports.Add(i);
            }
            else if (int.TryParse(t, out int port) && port is >= 1 and <= 65535)
                ports.Add(port);
        }
        return ports.OrderBy(p => p).ToList();
    }

    // ── Network range auto-detect and Populate ────────────────────────────────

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

                        // Skip APIPA and loopback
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

                        var subnetIp = new System.Net.IPAddress(subnetBytes);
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
                            var prefixIp = new System.Net.IPAddress(prefixBytes);
                            ranges.Add($"{prefixIp}/64");
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Error populating network ranges: {ex.Message}");
        }

        // Add standard link-local IPv6 prefix fe80::/112 as a handy option
        ranges.Add("fe80::/112");

        // Deduplicate and sort (IPv4 first, then IPv6)
        var sortedRanges = ranges
            .Distinct()
            .OrderBy(r => r.Contains(':')) // false (IPv4) comes before true (IPv6)
            .ThenBy(r => r)
            .ToList();

        RangesText.ItemsSource = sortedRanges;

        // Set default text to the first detected IPv4 network
        var firstIpv4 = sortedRanges.FirstOrDefault(r => !r.Contains(':'));
        if (firstIpv4 != null)
        {
            RangesText.Text = firstIpv4;
        }
        else if (sortedRanges.Count > 0)
        {
            RangesText.Text = sortedRanges[0];
        }
    }

    private bool FilterResults(object item)
    {
        if (item is not ScanResult r) return false;
        if (!NetworkScanner.Core.NetworkScannerUtils.IsIpInRanges(r.IPAddress, RangesText.Text)) return false;
        if (r.IsCached)
            return ShowCachedCheck.IsChecked == true;
        if (!r.IsOnline)
            return ShowOfflineCheck.IsChecked == true;
        return true;
    }

    private void FilterCheckBox_Click(object sender, RoutedEventArgs e)
    {
        _resultsView?.Refresh();
        RefreshStatusCounts();
    }

    // ── Button handlers ───────────────────────────────────────────────────────

    private async Task LoadCachedDevicesAsync()
    {
        try
        {
            var devices = await _dbService.GetAllDevicesAsync();
            int loaded = 0;

            foreach (var d in devices)
            {
                var mac = DeviceIdentityHelper.NormalizeMac(d.MACAddress);
                if (mac is null) continue;

                d.IsCached = true;

                var existing = DeviceIdentityHelper.FindExistingRow(_results, mac, d.IPAddress ?? string.Empty, r => r.MACAddress ?? string.Empty, r => r.IPAddress);
                if (existing is not null)
                {
                    existing.IPAddress = d.IPAddress ?? existing.IPAddress;
                    existing.IsCached = true;
                    existing.IsOnline = false;
                    DeviceIdentityHelper.ApplyUserMetadata(existing, d);
                    if (!string.IsNullOrWhiteSpace(existing.IPAddress))
                        _resultIPIndex.Add(existing.IPAddress);
                    _resultMacIndex.Add(mac);
                    continue;
                }

                if (string.IsNullOrWhiteSpace(d.IPAddress)) continue;

                _results.Add(d);
                _resultIPIndex.Add(d.IPAddress);
                _resultMacIndex.Add(mac);
                loaded++;
            }

            if (loaded > 0)
                RefreshStatusCounts();
        }
        catch
        {
            // non-fatal startup cache load
        }
    }
    private void ApplyDefaultColumnOrder()
    {
        var desired = new[]
        {
            "State",
            "IP Address",
            "Hostname",
            "Open Ports",
            "MAC Address",
            "Vendor",
            "IPv6 Address",
            "Custom Name",
            "Last Seen",
            "First Seen"
        };

        for (int i = 0; i < desired.Length; i++)
        {
            var col = ResultsGrid.Columns.FirstOrDefault(c =>
                string.Equals(c.Header?.ToString(), desired[i], StringComparison.OrdinalIgnoreCase));
            if (col != null)
                col.DisplayIndex = i;
        }
    }

    private sealed class ColumnLayoutItem
    {
        public string Header { get; set; } = "";
        public bool Visible { get; set; }
        public int DisplayIndex { get; set; }
    }

    private void SaveColumnLayout()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_columnLayoutPath)!);

            var layout = ResultsGrid.Columns
                .Where(c => !string.IsNullOrWhiteSpace(c.Header?.ToString()))
                .Select(c => new ColumnLayoutItem
                {
                    Header = c.Header!.ToString()!,
                    Visible = c.Visibility == Visibility.Visible,
                    DisplayIndex = c.DisplayIndex
                })
                .OrderBy(i => i.DisplayIndex)
                .ToList();

            var json = JsonSerializer.Serialize(layout, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_columnLayoutPath, json);
        }
        catch
        {
            // non-fatal
        }
    }

    private void LoadColumnLayoutOrDefault()
    {
        try
        {
            if (!File.Exists(_columnLayoutPath))
            {
                ApplyDefaultColumnOrder();
                SaveColumnLayout();
                return;
            }

            var json = File.ReadAllText(_columnLayoutPath);
            var layout = JsonSerializer.Deserialize<List<ColumnLayoutItem>>(json);
            if (layout == null || layout.Count == 0)
                throw new InvalidDataException("Invalid column layout file");

            foreach (var item in layout)
            {
                var col = ResultsGrid.Columns.FirstOrDefault(c =>
                    string.Equals(c.Header?.ToString(), item.Header, StringComparison.OrdinalIgnoreCase));
                if (col != null)
                    col.Visibility = item.Visible ? Visibility.Visible : Visibility.Collapsed;
            }

            int idx = 0;
            foreach (var item in layout.OrderBy(i => i.DisplayIndex))
            {
                var col = ResultsGrid.Columns.FirstOrDefault(c =>
                    string.Equals(c.Header?.ToString(), item.Header, StringComparison.OrdinalIgnoreCase));
                if (col != null)
                    col.DisplayIndex = idx++;
            }
        }
        catch
        {
            // Corrupt/invalid layout: fall back and rewrite a clean file
            ApplyDefaultColumnOrder();
            try { SaveColumnLayout(); } catch { }
        }
    }

    private void ColumnsButton_Click(object sender, RoutedEventArgs e)
    {
        var menu = new ContextMenu();

        foreach (var col in ResultsGrid.Columns)
        {
            var header = col.Header?.ToString();
            if (string.IsNullOrWhiteSpace(header))
                continue;

            var item = new MenuItem
            {
                Header = header,
                IsCheckable = true,
                IsChecked = col.Visibility == Visibility.Visible,
                StaysOpenOnClick = true
            };

            item.Click += (_, _) =>
            {
                col.Visibility = item.IsChecked ? Visibility.Visible : Visibility.Collapsed;
                SaveColumnLayout();
            };

            menu.Items.Add(item);
        }

        menu.PlacementTarget = ColumnsButton;
        menu.IsOpen = true;
    }

    private void OptionsButton_Click(object sender, RoutedEventArgs e)
    {
        OptionsPopup.IsOpen = !OptionsPopup.IsOpen;
    }

    private void StartButton_Click(object sender, RoutedEventArgs e)
    {
        if (_scannerService.IsScanning || _periodicCts != null)
        {
            _scannerService.StopScan();
            StartButton.Content   = "Scan";
            StartButton.IsEnabled = true;
            App.PlayScanStopped();

            _periodicCts?.Cancel();
            _periodicCts = null;
            RefreshStatusCounts();
            return;
        }

        StartScan();
    }

    private void StartScan()
    {
        _periodicCts?.Cancel();
        _periodicCts = null;

        // Split on commas AND newlines so users can enter multiple ranges either way:
        //   "192.168.2.0/24, 192.168.4.0/24"  (comma-separated on one line)
        //   or one range per line
        var ranges = RangesText.Text
            .Split(new[] { ",", "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries)
            .Select(r => r.Trim()).Where(r => r.Length > 0).ToList();

        if (ranges.Count == 0)
        {
            MessageBox.Show("Please enter an IP range.\n\nExamples:\n  192.168.1.0/24\n  192.168.1.1-254",
                "No Range", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var ports = ParsePorts(PortsText.Text);
        if (ports.Count == 0)
        {
            MessageBox.Show("Please enter at least one port.\n\nExamples:\n  80\n  22,80,443\n  8080-8090",
                "No Ports", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        ClearSearch();

        foreach (var r in _results)
        {
            r.IsOnline = false;
            r.IsCached = true;
        }
        _resultsView?.Refresh();

        StartButton.IsEnabled = false;
        StartButton.Content   = "Stop";
        Dispatcher.InvokeAsync(async () => { await Task.Delay(300); StartButton.IsEnabled = true; });

        _ = _scannerService.StartScanAsync(new ScanOptions
        {
            IPRanges     = ranges,
            Ports        = ports,
            ResolveDNS   = true,
            LookupMAC    = true,
            LookupVendor = true,
            ScanIPv4     = true,
            ScanIPv6     = ScanIPv6Check.IsChecked == true,
        });
    }

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        _results.Clear();
        _resultIPIndex.Clear();
        _resultMacIndex.Clear();
        ClearSearch();
        UpdateStatus("Ready");
    }

    private void ExportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_results.Count == 0)
        {
            MessageBox.Show("No results to export.", "Export",
                MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dlg = new SaveFileDialog
        {
            Filter     = "CSV files|*.csv|All files|*.*",
            DefaultExt = "csv",
            FileName   = $"scan-{DateTime.Now:yyyyMMdd-HHmmss}",
        };

        if (dlg.ShowDialog() != true) return;

        try
        {
            static string Esc(string? v) =>
                v is null ? "\"\"" : "\"" + v.Replace("\"", "\"\"") + "\"";

            using var w = new StreamWriter(dlg.FileName);
            w.WriteLine("IP Address,Hostname,MAC Address,Vendor,Open Ports,IPv6 Address");
            foreach (var r in _results)
                w.WriteLine($"{Esc(r.IPAddress)},{Esc(r.Hostname)},{Esc(r.MACAddress)}," +
                            $"{Esc(r.Vendor)},{Esc(string.Join("; ", r.OpenPorts))},{Esc(r.IPv6Address)}");

            MessageBox.Show($"Exported {_results.Count} results to {Path.GetFileName(dlg.FileName)}.",
                "Export Complete");
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Export failed: {ex.Message}", "Error",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ── Grid management ───────────────────────────────────────────────────────

    private void AddResultToGrid(ScanResult result)
    {
        var now = DateTime.Now;

        result.IsOnline = result.IsResponsive;
        result.IsCached = false;
        result.ScanTime = now;
        result.FirstSeen ??= now;
        result.LastSeen = now;

        var normalizedMac = DeviceIdentityHelper.NormalizeMac(result.MACAddress);
        ScanResult rowForPersistence = result;

        var existingByMac = normalizedMac is not null
            ? DeviceIdentityHelper.FindExistingRow(_results, normalizedMac, string.Empty, r => r.MACAddress ?? string.Empty, r => r.IPAddress)
            : null;
        var existingByIp = _results.FirstOrDefault(r => r.IPAddress == result.IPAddress);

        if (existingByMac is not null)
        {
            var oldIp = existingByMac.IPAddress;
            DeviceIdentityHelper.MergeScanFields(existingByMac, result);
            existingByMac.FirstSeen ??= result.FirstSeen ?? now;
            if (!string.Equals(oldIp, result.IPAddress, StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(oldIp) && !_results.Any(r => r != existingByMac && r.IPAddress == oldIp))
                    _resultIPIndex.Remove(oldIp);
                _resultIPIndex.Add(result.IPAddress);
            }
            rowForPersistence = existingByMac;
        }
        else if (existingByIp is not null && normalizedMac is not null &&
                 DeviceIdentityHelper.NormalizeMac(existingByIp.MACAddress) is string existingMac &&
                 !string.Equals(existingMac, normalizedMac, StringComparison.OrdinalIgnoreCase))
        {
            existingByIp.IsOnline = false;
            existingByIp.IsCached = true;
            _results.Add(result);
            _resultIPIndex.Add(result.IPAddress);
            _resultMacIndex.Add(normalizedMac);
            rowForPersistence = result;
            _ = HydrateUserMetadataWpfAsync(result, normalizedMac);
        }
        else if (existingByIp is not null)
        {
            DeviceIdentityHelper.MergeScanFields(existingByIp, result);
            existingByIp.FirstSeen ??= result.FirstSeen ?? now;
            if (normalizedMac is not null && DeviceIdentityHelper.NormalizeMac(existingByIp.MACAddress) is null)
            {
                existingByIp.MACAddress = result.MACAddress;
                _resultMacIndex.Add(normalizedMac);
                _ = HydrateUserMetadataWpfAsync(existingByIp, normalizedMac);
            }
            rowForPersistence = existingByIp;
        }
        else
        {
            _results.Add(result);
            _resultIPIndex.Add(result.IPAddress);
            if (normalizedMac is not null)
            {
                _resultMacIndex.Add(normalizedMac);
                _ = HydrateUserMetadataWpfAsync(result, normalizedMac);
            }
            rowForPersistence = result;
        }

        RefreshStatusCounts();
        _resultsView?.Refresh();

        if (!string.IsNullOrEmpty(SearchBox.Text))
            RefreshSearchHighlights();

        _ = Task.Run(async () =>
        {
            try { await _dbService.UpsertDeviceAsync(rowForPersistence); }
            catch { /* non-fatal persistence failure */ }
        });
    }

    private async Task HydrateUserMetadataWpfAsync(ScanResult row, string normalizedMac)
    {
        try
        {
            var dbDevice = await _dbService.GetDeviceByMacAsync(normalizedMac);
            if (dbDevice is null) return;
            await Dispatcher.InvokeAsync(() => DeviceIdentityHelper.ApplyUserMetadata(row, dbDevice));
        }
        catch { }
    }

    private void UpdateStatus(string status) => StatusText.Text = status;

    private void RefreshStatusCounts()
    {
        int live = _results.Count(r => !r.IsCached);
        int cached = _results.Count(r => r.IsCached);
        UpdateStatus($"Live: {live} | Cached: {cached} | Total: {_results.Count}");
    }

    private void OnScanCompleted()
    {
        StartButton.Content   = "Scan";
        StartButton.IsEnabled = true;

        _resultsView?.Refresh();

        int live = _results.Count(r => !r.IsCached);
        int cached = _results.Count(r => r.IsCached);
        int total = _results.Count;

        App.PlayScanComplete();

        if (PeriodicScanCheck.IsChecked == true)
        {
            StartButton.Content = "Stop";
            _ = StartPeriodicCountdownAsync();
        }
        else
        {
            UpdateStatus($"Scan complete | Live: {live} | Cached: {cached} | Total: {total}");
        }
    }

    private async Task StartPeriodicCountdownAsync()
    {
        _periodicCts?.Cancel();
        _periodicCts = new CancellationTokenSource();
        var token = _periodicCts.Token;

        try
        {
            int intervalMin = 5;
            if (PeriodicIntervalCombo.SelectedItem is ComboBoxItem item && int.TryParse(item.Tag?.ToString(), out int val))
            {
                intervalMin = val;
            }

            int remainingSeconds = intervalMin * 60;
            while (remainingSeconds > 0)
            {
                token.ThrowIfCancellationRequested();

                int minutes = remainingSeconds / 60;
                int seconds = remainingSeconds % 60;

                int live = _results.Count(r => !r.IsCached);
                int cached = _results.Count(r => r.IsCached);
                UpdateStatus($"Next scan in {minutes:D2}:{seconds:D2} | Live: {live} | Cached: {cached} | Total: {_results.Count}");

                await Task.Delay(1000, token);
                remainingSeconds--;
            }

            token.ThrowIfCancellationRequested();
            StartScan();
        }
        catch (OperationCanceledException)
        {
            // Count cancelled
        }
    }

    private void PeriodicScanCheck_Changed(object sender, RoutedEventArgs e)
    {
        if (PeriodicScanCheck.IsChecked != true)
        {
            _periodicCts?.Cancel();
            _periodicCts = null;
            StartButton.Content = "Scan";
            RefreshStatusCounts();
        }
        else if (!_scannerService.IsScanning && _periodicCts == null)
        {
            StartScan();
        }
    }

    // ── Context menu ──────────────────────────────────────────────────────────
    //
    //  Copy  ▶  IP Address       — copies that field to clipboard
    //           Hostname
    //           MAC Address
    //           Vendor
    //           Open Ports
    //           IPv6 Address
    //
    //  Browse ▶  :80             — opens http://ip:port in default browser
    //            :443              (https for 443/8443, http otherwise)
    //            :8080
    //
    //  Shell  ▶  SSH :22         — opens ssh user@ip in Windows Terminal / PowerShell
    //            RDP :3389         (mstsc /v:ip for 3389)
    //            :port             (generic: opens WT with the address copied)

    private void ResultsGrid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        var row = (ResultsGrid.SelectedItem as ScanResult)
               ?? _results.FirstOrDefault();

        var menu = ResultsGrid.ContextMenu!;
        menu.Items.Clear();

        if (row == null)
        {
            e.Handled = true; // nothing selected — suppress menu
            return;
        }

        // ── Copy submenu ─────────────────────────────────────────────────────
        var copy = new MenuItem { Header = "Copy" };
        AddCopyItem(copy, "IP Address",   row.IPAddress);
        AddCopyItem(copy, "Hostname",     row.Hostname);
        AddCopyItem(copy, "MAC Address",  row.MACAddress);
        AddCopyItem(copy, "Vendor",       row.Vendor);
        AddCopyItem(copy, "Open Ports",   row.OpenPortsString);
        AddCopyItem(copy, "IPv6 Address", row.IPv6Address);
        menu.Items.Add(copy);

        // ── Browse submenu ───────────────────────────────────────────────────
        if (row.OpenPorts.Count > 0)
        {
            var browse = new MenuItem { Header = "Browse" };
            foreach (var port in row.OpenPorts)
            {
                // Use https for well-known TLS ports, http otherwise
                var scheme = port is 443 or 8443 or 9443 ? "https" : "http";
                var url    = $"{scheme}://{row.IPAddress}:{port}";
                var item   = new MenuItem { Header = $":{port}  ({scheme})", Tag = url };
                item.Click += (_, _) => OpenUrl((string)((MenuItem)item).Tag);
                browse.Items.Add(item);
            }
            menu.Items.Add(browse);
        }

        // ── Shell submenu ────────────────────────────────────────────────────
        if (row.OpenPorts.Count > 0 || !string.IsNullOrEmpty(row.IPAddress))
        {
            var shell = new MenuItem { Header = "Shell" };

            // SSH (port 22)
            if (row.OpenPorts.Contains(22))
            {
                var ssh = new MenuItem { Header = $"SSH  ({row.IPAddress}:22)" };
                ssh.Click += (_, _) => OpenShell("ssh", row.IPAddress, 22);
                shell.Items.Add(ssh);
            }

            // RDP (port 3389)
            if (row.OpenPorts.Contains(3389))
            {
                var rdp = new MenuItem { Header = $"RDP  ({row.IPAddress}:3389)" };
                rdp.Click += (_, _) => OpenRdp(row.IPAddress);
                shell.Items.Add(rdp);
            }

            // All other open ports as generic terminal entries
            var otherPorts = row.OpenPorts.Where(p => p is not 22 and not 3389);
            if (otherPorts.Any() && shell.Items.Count > 0)
                shell.Items.Add(new Separator());

            foreach (var port in otherPorts)
            {
                var p    = port; // capture
                var item = new MenuItem { Header = $":{p}  ({row.IPAddress}:{p})" };
                item.Click += (_, _) => OpenShell(null, row.IPAddress, p);
                shell.Items.Add(item);
            }

            // Even with no open ports, offer a bare terminal to the IP
            if (shell.Items.Count == 0)
            {
                var bare = new MenuItem { Header = $"Terminal → {row.IPAddress}" };
                bare.Click += (_, _) => OpenShell(null, row.IPAddress, 0);
                shell.Items.Add(bare);
            }

            menu.Items.Add(shell);
        }
    }

    private static void AddCopyItem(MenuItem parent, string label, string? value)
    {
        var item = new MenuItem
        {
            Header    = label,
            IsEnabled = !string.IsNullOrEmpty(value),
        };
        item.Click += (_, _) =>
        {
            try { Clipboard.SetText(value ?? ""); }
            catch { /* clipboard may be locked */ }
        };
        parent.Items.Add(item);
    }

    private void VersionLink_RequestNavigate(object sender,
        System.Windows.Navigation.RequestNavigateEventArgs e)
    {
        OpenUrl(e.Uri.AbsoluteUri);
        e.Handled = true;
    }

    private static void OpenUrl(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (Exception ex) { MessageBox.Show($"Could not open browser:\n{ex.Message}"); }
    }

    private static void OpenRdp(string ip)
    {
        try { Process.Start(new ProcessStartInfo("mstsc", $"/v:{ip}") { UseShellExecute = true }); }
        catch (Exception ex) { MessageBox.Show($"Could not open RDP:\n{ex.Message}"); }
    }

    private static void OpenShell(string? protocol, string ip, int port)
    {
        try
        {
            // Build the command string
            string cmd = protocol switch
            {
                "ssh" => $"ssh {ip}",
                _     => port > 0 ? $"# {ip}:{port}" : $"# {ip}",
            };

            // Try Windows Terminal first, fall back to PowerShell
            if (TryLaunch("wt.exe", $"new-tab -- powershell -NoExit -Command \"{cmd}\"")) return;
            if (TryLaunch("powershell.exe", $"-NoExit -Command \"{cmd}\"")) return;
            TryLaunch("cmd.exe", $"/k echo {cmd}");
        }
        catch (Exception ex) { MessageBox.Show($"Could not open shell:\n{ex.Message}"); }
    }

    private static bool TryLaunch(string exe, string args)
    {
        try
        {
            Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true });
            return true;
        }
        catch { return false; }
    }

    // ── Find button / popup ───────────────────────────────────────────────────

    private void FindButton_Click(object sender, RoutedEventArgs e) => OpenFindPopup();

    private void OpenFindPopup()
    {
        FindPopup.IsOpen = true;
        SearchBox.Focus();
        SearchBox.SelectAll();
    }

    // ── Search / Find ─────────────────────────────────────────────────────────
    // Searches across IP, Hostname, MAC, Vendor, IPv6, Ports (all columns).
    // Matching rows get a subtle blue tint via the IsSearchMatch property.
    // Enter / ↓ button = next match. Shift+Enter / ↑ button = previous match.

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        RefreshSearchHighlights();
        if (_searchMatches.Count > 0)
            NavigateToMatch(0);
        else
            SearchStatus.Text = _searchMatches.Count == 0 && SearchBox.Text.Length > 0
                ? "No matches" : "";
    }

    private void SearchBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            if (Keyboard.Modifiers.HasFlag(ModifierKeys.Shift))
                SearchPrev_Click(sender, e);
            else
                SearchNext_Click(sender, e);
            e.Handled = true;
        }
        else if (e.Key == Key.Escape)
        {
            FindPopup.IsOpen = false;
            e.Handled = true;
        }
    }

    private void SearchNext_Click(object sender, RoutedEventArgs e)
    {
        if (_searchMatches.Count == 0) return;
        NavigateToMatch((_searchIndex + 1) % _searchMatches.Count);
    }

    private void SearchPrev_Click(object sender, RoutedEventArgs e)
    {
        if (_searchMatches.Count == 0) return;
        NavigateToMatch((_searchIndex - 1 + _searchMatches.Count) % _searchMatches.Count);
    }

    private void RefreshSearchHighlights()
    {
        var term = SearchBox.Text.Trim();

        // Clear all highlights
        foreach (var r in _results)
            r.IsSearchMatch = false;
        _searchMatches.Clear();
        _searchIndex = -1;

        if (string.IsNullOrEmpty(term))
        {
            _searchTerm = "";
            foreach (var r in _results) r.SearchTerm = "";
            SearchStatus.Text = "";
            return;
        }

        _searchTerm = term;

        // Case-insensitive substring match across all visible fields
        foreach (var r in _results)
        {
            if (RowMatchesTerm(r, term))
            {
                r.IsSearchMatch = true;
                r.SearchTerm    = term;   // drives per-cell highlight
                _searchMatches.Add(r);
            }
            else
            {
                r.SearchTerm = "";
            }
        }

        SearchStatus.Text = _searchMatches.Count switch
        {
            0 => "No matches",
            1 => "1 match",
            _ => $"{_searchMatches.Count} matches",
        };
    }

    private static bool RowMatchesTerm(ScanResult r, string term)
    {
        var ci = StringComparison.OrdinalIgnoreCase;
        return (r.IPAddress?.Contains(term, ci)      == true) ||
               (r.Hostname?.Contains(term, ci)       == true) ||
               (r.MACAddress?.Contains(term, ci)     == true) ||
               (r.Vendor?.Contains(term, ci)         == true) ||
               (r.IPv6Address?.Contains(term, ci)    == true) ||
               (r.OpenPortsString?.Contains(term, ci) == true);
    }

    private void NavigateToMatch(int index)
    {
        if (_searchMatches.Count == 0) return;
        _searchIndex = index;
        var target = _searchMatches[_searchIndex];

        // Scroll and select the target row
        ResultsGrid.ScrollIntoView(target);
        ResultsGrid.SelectedItem = target;

        SearchStatus.Text = $"{_searchIndex + 1} / {_searchMatches.Count}";
    }

    private void ClearSearch()
    {
        _searchTerm = "";
        foreach (var r in _results) { r.IsSearchMatch = false; r.SearchTerm = ""; }
        _searchMatches.Clear();
        _searchIndex  = -1;
        SearchStatus.Text = "";
    }

    // ── Sorting ───────────────────────────────────────────────────────────────
    // We handle ALL column sorts manually so that the DataGrid's built-in
    // ICollectionView sort never runs. Mixing the two causes the sort state
    // to desync after switching columns, making subsequent sorts go haywire.

    private void ResultsGrid_Sorting(object sender, DataGridSortingEventArgs e)
    {
        // Always take full control — never let DataGrid sort the collection itself
        e.Handled = true;

        var header = e.Column.SortMemberPath ?? e.Column.Header?.ToString() ?? "";
        var asc    = e.Column.SortDirection != ListSortDirection.Ascending;

        try
        {
            List<ScanResult> sorted;

            if (header == "IPAddress")
            {
                // Numeric IP sort
                var comparer = new ByteArrayComparer();
                sorted = asc
                    ? _results.OrderBy(r =>
                          System.Net.IPAddress.TryParse(r.IPAddress, out var a)
                              ? a.GetAddressBytes() : Array.Empty<byte>(), comparer).ToList()
                    : _results.OrderByDescending(r =>
                          System.Net.IPAddress.TryParse(r.IPAddress, out var a)
                              ? a.GetAddressBytes() : Array.Empty<byte>(), comparer).ToList();
            }
            else
            {
                // Alphabetic sort on whatever property SortMemberPath points to
                sorted = asc
                    ? _results.OrderBy(r => GetSortKey(r, header),
                          StringComparer.OrdinalIgnoreCase).ToList()
                    : _results.OrderByDescending(r => GetSortKey(r, header),
                          StringComparer.OrdinalIgnoreCase).ToList();
            }

            // Update the collection in-place
            _results.Clear();
            foreach (var r in sorted) _results.Add(r);

            // Update sort-arrow indicators: show only on the clicked column
            foreach (var col in ResultsGrid.Columns)
                col.SortDirection = col == e.Column
                    ? (asc ? ListSortDirection.Ascending : ListSortDirection.Descending)
                    : (ListSortDirection?)null;

            // Re-apply search highlights after sort
            if (!string.IsNullOrEmpty(_searchTerm))
                RefreshSearchHighlights();
        }
        catch { /* ignore */ }
    }

    private static string GetSortKey(ScanResult r, string memberPath) => memberPath switch
    {
        "IPAddress"       => r.IPAddress       ?? "",
        "Hostname"        => r.Hostname        ?? "",
        "MACAddress"      => r.MACAddress      ?? "",
        "Vendor"          => r.Vendor          ?? "",
        "OpenPortsString" => r.OpenPortsString ?? "",
        "IPv6Address"     => r.IPv6Address     ?? "",
        "CustomName"      => r.CustomName      ?? "",
        "StateLabel"      => r.StateLabel      ?? "",
        "IsOnline"        => r.IsOnline ? "1" : "0",
        "IsCached"        => r.IsCached ? "1" : "0",
        "FirstSeen"       => r.FirstSeen?.ToString("O") ?? "",
        "LastSeen"        => r.LastSeen?.ToString("O") ?? "",
        _                 => r.IPAddress       ?? "",
    };

    // ── Trackpad / Mouse Horizontal Gesture Scrolling ─────────────────────────

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        var source = PresentationSource.FromVisual(this) as System.Windows.Interop.HwndSource;
        source?.AddHook(WndProc);
    }

    private const int WM_MOUSEHWHEEL = 0x020E;

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_MOUSEHWHEEL)
        {
            int delta = (short)((uint)wParam >> 16);
            var scrollViewer = GetScrollViewer(ResultsGrid);
            if (scrollViewer != null)
            {
                // Scroll horizontally. A positive delta is tilt right (increase offset).
                scrollViewer.ScrollToHorizontalOffset(scrollViewer.HorizontalOffset + delta);
                handled = true;
            }
        }
        return IntPtr.Zero;
    }

    private static ScrollViewer? GetScrollViewer(DependencyObject depObj)
    {
        if (depObj is ScrollViewer viewer) return viewer;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(depObj); i++)
        {
            var child = VisualTreeHelper.GetChild(depObj, i);
            var result = GetScrollViewer(child);
            if (result != null) return result;
        }
        return null;
    }

    // Simple ICommand wrapper for InputBindings
    private sealed class RelayCommand(Action<object?> execute) : System.Windows.Input.ICommand
    {
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? p) => true;
        public void Execute(object? p) => execute(p);
    }

    private sealed class ByteArrayComparer : IComparer<byte[]>
    {
        public int Compare(byte[]? x, byte[]? y)
        {
            if (x is null || y is null) return 0;
            for (int i = 0; i < Math.Min(x.Length, y.Length); i++)
            {
                int c = x[i].CompareTo(y[i]);
                if (c != 0) return c;
            }
            return x.Length.CompareTo(y.Length);
        }
    }

    private static bool IsRunningAsAdmin()
    {
        try
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private void RestartAdminBtn_Click(object sender, RoutedEventArgs e)
    {
        var exePath = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
        if (string.IsNullOrEmpty(exePath)) return;

        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = true,
            Verb = "runas"
        };

        try
        {
            System.Diagnostics.Process.Start(psi);
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to restart as Administrator: {ex.Message}", "Elevation Failed", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void MDnsButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var mdnsWindow = new MDnsMonitorWindow();
            mdnsWindow.Show();
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Failed to open mDNS Monitor: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }
}

/// <summary>
/// A TextBlock that highlights occurrences of SearchTerm within its Text
/// by splitting the text into alternating normal/highlighted Runs.
/// The highlight colour is a bright yellow-orange that is readable on both
/// dark and light backgrounds (#FFB300 background, black foreground).
/// </summary>
public class HighlightTextBlock : TextBlock
{
    public static readonly DependencyProperty SearchTermProperty =
        DependencyProperty.Register(nameof(SearchTerm), typeof(string),
            typeof(HighlightTextBlock),
            new FrameworkPropertyMetadata(string.Empty, OnSearchTermChanged));

    public string SearchTerm
    {
        get => (string)GetValue(SearchTermProperty);
        set => SetValue(SearchTermProperty, value);
    }

    // Rebind Text property so we can observe it too
    public new static readonly DependencyProperty TextProperty =
        DependencyProperty.Register(nameof(Text), typeof(string),
            typeof(HighlightTextBlock),
            new FrameworkPropertyMetadata(string.Empty, OnSearchTermChanged));

    public new string? Text
    {
        get => (string?)GetValue(TextProperty);
        set => SetValue(TextProperty, value);
    }

    private static void OnSearchTermChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        => ((HighlightTextBlock)d).UpdateInlines();

    private static readonly Brush HighlightBg = new SolidColorBrush(Color.FromRgb(0xFF, 0xB3, 0x00)); // amber
    private static readonly Brush HighlightFg = Brushes.Black;

    private void UpdateInlines()
    {
        Inlines.Clear();
        var text = Text ?? string.Empty;
        var term = SearchTerm ?? string.Empty;

        if (string.IsNullOrEmpty(term) || string.IsNullOrEmpty(text))
        {
            Inlines.Add(new Run(text));
            return;
        }

        int pos = 0;
        while (pos < text.Length)
        {
            int idx = text.IndexOf(term, pos, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                Inlines.Add(new Run(text[pos..]));
                break;
            }
            if (idx > pos)
                Inlines.Add(new Run(text[pos..idx]));

            // Highlighted run — keep the original casing from the source text
            var hi = new Run(text.Substring(idx, term.Length))
            {
                Background = HighlightBg,
                Foreground = HighlightFg,
                FontWeight = FontWeights.SemiBold,
            };
            Inlines.Add(hi);
            pos = idx + term.Length;
        }
    }
}