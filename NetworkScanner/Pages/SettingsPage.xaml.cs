using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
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
