using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using NetworkScanner.Services;
using NetworkScanner.ViewModels;

namespace NetworkScanner.Pages;

public sealed partial class SettingsPage : Page
{
    public ScannerViewModel ViewModel { get; } = ((App)Application.Current).ScannerViewModel;

    public SettingsPage()
    {
        InitializeComponent();

        // Set after InitializeComponent so the XAML Minimum does not overwrite the saved values.
        PingTimeoutBox.Value = ViewModel.PingTimeoutMs;
        PortTimeoutBox.Value = ViewModel.PortTimeoutMs;
        IntervalBox.Value = ViewModel.PeriodicScanIntervalMinutes;

        SnmpCommunityBox.Text = ViewModel.SnmpCommunity;
        RouterAddressBox.Text = ViewModel.RouterAddress;

        UniFiAddressBox.Text = ViewModel.UniFiAddress;
        if (UniFiKeyStore.Read() is not null)
        {
            UniFiKeyBox.PlaceholderText = "Saved. Type to replace it.";
        }
    }

    private void SnmpCommunityBox_TextChanged(object sender, TextChangedEventArgs e) =>
        ViewModel.SnmpCommunity = SnmpCommunityBox.Text;

    private void RouterAddressBox_TextChanged(object sender, TextChangedEventArgs e) =>
        ViewModel.RouterAddress = RouterAddressBox.Text;

    private async void RouterTest_Click(object sender, RoutedEventArgs e)
    {
        var routers = System.Net.IPAddress.TryParse(RouterAddressBox.Text.Trim(), out var typed)
            ? new[] { typed }
            : RouterArpTable.DefaultGateways().ToArray();
        if (routers.Length == 0)
        {
            RouterStatus.Text = "No default gateway found. Enter the router's address.";
            return;
        }

        RouterStatus.Text = "Asking...";
        RouterTestButton.IsEnabled = false;
        var lines = new List<string>();
        foreach (var router in routers)
        {
            try
            {
                var table = await RouterArpTable.LoadAsync(
                    new System.Net.IPEndPoint(router, 161), SnmpCommunityBox.Text, CancellationToken.None);
                lines.Add($"{router} answered with {table.Count} addresses.");
            }
            catch (Exception ex)
            {
                lines.Add($"{router}: {ex.Message}");
            }
        }

        RouterStatus.Text = string.Join("\n", lines);
        RouterTestButton.IsEnabled = true;
    }

    // The certificate offered by the gateway, waiting for the user to approve it.
    private string? _offeredFingerprint;
    private string? _offeredAddress;

    private async void UniFiConnect_Click(object sender, RoutedEventArgs e) => await ConnectUniFiAsync(null);

    private async void UniFiTrust_Click(object sender, RoutedEventArgs e)
    {
        // Only for the address that offered this certificate.
        if (_offeredAddress == UniFiAddressBox.Text) await ConnectUniFiAsync(_offeredFingerprint);
        else await ConnectUniFiAsync(null);
    }

    private void UniFiRemove_Click(object sender, RoutedEventArgs e)
    {
        UniFiKeyStore.Remove();
        ViewModel.SetUniFiGateway(string.Empty, string.Empty);
        UniFiAddressBox.Text = string.Empty;
        UniFiKeyBox.Password = string.Empty;
        UniFiKeyBox.PlaceholderText = string.Empty;
        UniFiTrustButton.Visibility = Visibility.Collapsed;
        UniFiStatus.Text = "Removed.";
    }

    private async Task ConnectUniFiAsync(string? approvedFingerprint)
    {
        UniFiTrustButton.Visibility = Visibility.Collapsed;

        var typed = UniFiAddressBox.Text;
        var address = UniFiDirectory.ParseAddress(typed);
        var key = string.IsNullOrWhiteSpace(UniFiKeyBox.Password) ? UniFiKeyStore.Read() : UniFiKeyBox.Password.Trim();
        if (address is null || key is null)
        {
            UniFiStatus.Text = "Enter the gateway address (https only) and an API key.";
            return;
        }

        // A trusted certificate belongs to one address.
        var sameAddress = address == UniFiDirectory.ParseAddress(ViewModel.UniFiAddress);
        var fingerprint = approvedFingerprint ?? (sameAddress ? ViewModel.UniFiFingerprint : string.Empty);
        string? offered = null;

        UniFiStatus.Text = "Connecting...";
        UniFiConnectButton.IsEnabled = false;
        try
        {
            using var http = UniFiDirectory.CreateClient(address, key, fingerprint, x => offered = x);
            var clients = await UniFiDirectory.LoadAsync(http, CancellationToken.None);

            UniFiKeyStore.Save(key);
            ViewModel.SetUniFiGateway(typed, fingerprint);
            UniFiKeyBox.Password = string.Empty;
            UniFiKeyBox.PlaceholderText = "Saved. Type to replace it.";
            UniFiStatus.Text = $"Connected. The gateway lists {clients.Count} clients. Scans will use it.";
        }
        catch (Exception ex) when (offered is not null)
        {
            _ = ex;
            _offeredFingerprint = offered;
            _offeredAddress = typed;
            UniFiStatus.Text =
                "Windows does not trust this gateway's certificate, which is normal for a self-signed one. " +
                $"Its SHA-256 fingerprint is {offered}. Trust it only if this is your gateway.";
            UniFiTrustButton.Visibility = Visibility.Visible;
        }
        catch (Exception ex)
        {
            UniFiStatus.Text = $"Could not connect: {ex.Message}";
        }
        finally
        {
            UniFiConnectButton.IsEnabled = true;
        }
    }

    private void PingTimeoutBox_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) =>
        Apply(sender, args.NewValue, args.OldValue, v => ViewModel.PingTimeoutMs = v);

    private void PortTimeoutBox_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) =>
        Apply(sender, args.NewValue, args.OldValue, v => ViewModel.PortTimeoutMs = v);

    private void IntervalBox_ValueChanged(NumberBox sender, NumberBoxValueChangedEventArgs args) =>
        Apply(sender, args.NewValue, args.OldValue, v => ViewModel.PeriodicScanIntervalMinutes = v);

    // A cleared NumberBox reports NaN: put the previous value back.
    private static void Apply(NumberBox box, double value, double previous, Action<int> set)
    {
        if (double.IsNaN(value))
        {
            if (!double.IsNaN(previous)) box.Value = previous;
            return;
        }

        set((int)Math.Round(value));
    }
}
