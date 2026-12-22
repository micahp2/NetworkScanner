using System;
namespace NetworkScanner.Models;

using System.ComponentModel;
using System.Runtime.CompilerServices;

public class ScanResult : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (!Equals(field, value))
        {
            field = value;
            PropertyChanged?.Invoke(this, new(name));
            return true;
        }
        return false;
    }

    private string _ipAddress = "";
    private string _ipVersion = "IPv4";
    private string? _hostname;
    private string? _macAddress;
    private string? _vendor;
    private string? _ipv6Address;
    private List<int> _openPorts = new();
    private DateTime _scanTime = DateTime.Now;
    private bool _isResponsive;
    private bool _isSearchMatch;
    private string _searchTerm = "";
    private bool _isOnline;
    private bool _isCached;

    public string  IPAddress   { get => _ipAddress;   set => Set(ref _ipAddress, value); }
    public string  IPVersion   { get => _ipVersion;   set => Set(ref _ipVersion, value); }
    public string? Hostname    { get => _hostname;    set => Set(ref _hostname, value); }
    public string? MACAddress  { get => _macAddress;  set => Set(ref _macAddress, value); }
    public string? Vendor      { get => _vendor;      set => Set(ref _vendor, value); }
    public string? IPv6Address { get => _ipv6Address; set => Set(ref _ipv6Address, value); }

    public List<int> OpenPorts
    {
        get => _openPorts;
        set { Set(ref _openPorts, value); PropertyChanged?.Invoke(this, new(nameof(OpenPortsString))); }
    }

    public string OpenPortsString
    {
        get => string.Join(", ", _openPorts);
        set
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var ports = value.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(x => int.TryParse(x.Trim(), out var p) ? p : -1)
                .Where(p => p is >= 1 and <= 65535)
                .Distinct()
                .OrderBy(p => p)
                .ToList();
            if (ports.Count > 0)
            {
                Set(ref _openPorts, ports);
                PropertyChanged?.Invoke(this, new(nameof(OpenPortsString)));
            }
        }
    }

    public DateTime ScanTime      { get => _scanTime;      set => Set(ref _scanTime, value); }
    public bool     IsResponsive  { get => _isResponsive;  set => Set(ref _isResponsive, value); }
    /// <summary>True while the host is still being scanned; more details will follow.</summary>
    public bool     IsPartial     { get; set; }
    /// <summary>Set by the search UI to highlight matching rows. Not persisted.</summary>
    public bool   IsSearchMatch { get => _isSearchMatch; set => Set(ref _isSearchMatch, value); }
    /// <summary>Current search term ?" drives per-cell text highlight. Not persisted.</summary>
    public string SearchTerm    { get => _searchTerm;    set => Set(ref _searchTerm, value); }

    public string? CustomName { get; set; }
    public string? OperatingSystem { get; set; }
    public string? OsHint { get; set; }
    public string? OsHintSource { get; set; }
    public string DeviceIconKey { get; set; } = "Generic";
    public string? TagsJson { get; set; }
    public string? Notes { get; set; }
    public string? PortActionsJson { get; set; }
    public DateTime? FirstSeen { get; set; }
    public DateTime? LastSeen { get; set; }
    public bool IsOnline 
    { 
        get => _isOnline; 
        set 
        { 
            if (Set(ref _isOnline, value))
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StateLabel)));
            }
        } 
    }
    public bool IsCached 
    { 
        get => _isCached; 
        set 
        { 
            if (Set(ref _isCached, value))
            {
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StateLabel)));
            }
        } 
    }

    public string StateLabel
    {
        get
        {
            if (IsOnline) return "Live";
            if (IsCached) return "Cached";
            return "Offline";
        }
    }
}



